package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrp/wsman"
)

func cleanupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
}

func parseID(s string) (uuid.UUID, error) {
	id, err := uuid.Parse(s)
	if err != nil || id == uuid.Nil || !strings.EqualFold(id.String(), s) {
		return uuid.Nil, errors.New("expected nonzero UUID")
	}
	return id, nil
}

const maxStateBytes = 1 << 20

// validateState builds a private copy of the recovery map. No path or script
// from a state file can enter a remote command.
func validateState(s *SessionState) (map[string]*asyncJob, error) {
	if s == nil || s.MessageID < 0 || len(s.OutputPaths) > 0 {
		return nil, errors.New("invalid or legacy session state")
	}
	if _, err := parseID(s.PoolID); err != nil {
		return nil, errors.New("invalid pool ID")
	}
	if s.SessionID != "" {
		if _, err := parseID(strings.TrimPrefix(s.SessionID, "uuid:")); err != nil {
			return nil, errors.New("invalid session ID")
		}
	}
	if err := s.validateTransport(); err != nil {
		return nil, err
	}
	return s.recoveryJobs()
}

func (s *SessionState) validateTransport() error {
	switch s.Transport {
	case TransportNameWSMan:
		return s.validateWSManState()
	case TransportNameHvSocket:
		if _, err := parseID(s.VMID); err != nil || len(s.CommandIDs) > 0 || s.ShellID != "" || s.Locale != "" || s.DataLocale != "" || s.Endpoint != "" || s.ResourceURI != "" {
			return errors.New("invalid or mixed Hyper-V state")
		}
		return nil
	default:
		return errors.New("unknown session transport")
	}
}

func (s *SessionState) validateWSManState() error {
	if _, err := parseID(s.ShellID); err != nil || s.Endpoint == "" || s.ResourceURI == "" || len(s.OutputIDs) > 0 || s.VMID != "" || s.ServiceID != "" {
		return errors.New("incomplete or mixed WSMan state")
	}
	if (s.Locale == "") != (s.DataLocale == "") {
		return errors.New("incomplete WSMan shell locales")
	}
	opts := wsman.RequestOptions{Locale: s.Locale, DataLocale: s.DataLocale}
	if err := opts.Validate(); err != nil {
		return err
	}
	_, err := endpointURL(s.Endpoint, Config{})
	return err
}

func (s *SessionState) recoveryJobs() (map[string]*asyncJob, error) {
	jobs := make(map[string]*asyncJob)
	commands := make(map[string]bool)
	for raw, command := range s.CommandIDs {
		id, err := parseID(raw)
		if err != nil || !wsman.ValidCommandID(command) || jobs[id.String()] != nil || commands[command] {
			return nil, errors.New("invalid or duplicate WSMan job mapping")
		}
		commands[command] = true
		jobs[id.String()] = &asyncJob{commandID: command}
	}
	for raw, file := range s.OutputIDs {
		id, err := parseID(raw)
		if err != nil || !strings.EqualFold(id.String(), file) || jobs[id.String()] != nil {
			return nil, errors.New("invalid or duplicate detached job mapping")
		}
		jobs[id.String()] = &asyncJob{outputID: id.String()}
	}
	if len(s.PipelineIDs) != len(jobs) {
		return nil, errors.New("missing recovery mapping")
	}
	seen := make(map[uuid.UUID]bool)
	for _, raw := range s.PipelineIDs {
		id, err := parseID(raw)
		if err != nil || seen[id] || jobs[id.String()] == nil {
			return nil, errors.New("unknown or duplicate pipeline ID")
		}
		seen[id] = true
	}
	return jobs, nil
}

// ReconnectSession verifies target identity before opening a session.
func (c *Client) ReconnectSession(ctx context.Context, s *SessionState) error {
	jobs, err := validateState(s)
	if err != nil {
		return err
	}
	if s.Transport != c.config.Transport.String() {
		return errors.New("session transport mismatch")
	}
	if c.IsHvSocket() {
		if !strings.EqualFold(s.VMID, c.config.VMID) || s.ServiceID != c.config.ConfigurationName {
			return errors.New("VM or configuration mismatch")
		}
	} else if s.Endpoint != c.endpoint || s.ResourceURI != c.buildResourceURI() {
		return errors.New("WSMan target mismatch")
	} else if s.Locale != "" {
		// Older files did not record the shell's language settings. When
		// known, MS-WSMV 3.1.4.5.2 requires both to survive a new client.
		locale, data := c.config.WSManOptions.ShellLocales()
		if !strings.EqualFold(locale, s.Locale) || !strings.EqualFold(data, s.DataLocale) {
			return errors.New("WSMan shell locale mismatch")
		}
	}
	id, _ := parseID(s.PoolID)
	counter := uint64(s.MessageID) // #nosec G115 -- validateState rejects negative counters
	return c.establish(ctx, connectionRequest{poolID: id, shell: s.ShellID, messageID: counter, jobs: jobs, restore: true})
}

func (c *Client) snapshotState() (*SessionState, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := &SessionState{Transport: c.config.Transport.String(), PoolID: c.poolID.String(), SessionID: c.poolID.String(),
		CommandIDs: make(map[string]string), OutputIDs: make(map[string]string)}

	if c.psrpPool != nil {
		last := c.psrpPool.CurrentMessageID()
		if last > 1<<63-1 {
			return nil, errors.New("message ID exceeds session format")
		}
		s.MessageID = int64(last)
	}
	if c.IsHvSocket() {
		s.VMID, s.ServiceID = c.config.VMID, c.config.ConfigurationName
	} else {
		s.Endpoint, s.ResourceURI = c.endpoint, c.buildResourceURI()
		s.Locale, s.DataLocale = c.config.WSManOptions.ShellLocales()
		if c.backend != nil {
			s.ShellID = c.backend.ShellID()
		}
		if c.wsman != nil {
			s.SessionID = c.wsman.SessionID()
		}
	}
	for id, job := range c.jobs {
		if job.reading {
			return nil, errors.New("cannot snapshot an active recovery")
		}
		s.PipelineIDs = append(s.PipelineIDs, id)
		if c.IsHvSocket() {
			s.OutputIDs[id] = job.outputID
		} else {
			s.CommandIDs[id] = job.commandID
		}
	}
	slices.Sort(s.PipelineIDs)
	_, err := validateState(s)
	return s, err
}

// SaveState atomically replaces the destination with a new private file.
func (c *Client) SaveState(path string) error {
	state, err := c.snapshotState()
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	if len(data) > maxStateBytes {
		return errors.New("session state too large")
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".psrp-state-*")
	if err != nil {
		return err
	}
	staged := f.Name()
	defer func() {
		if staged != "" {
			_ = os.Remove(staged)
		}
	}()
	_, err = f.Write(data)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := os.Rename(staged, path); err != nil {
		return err
	}
	staged = ""
	return nil
}

// LoadState accepts one bounded JSON object in a regular file.
func LoadState(path string) (*SessionState, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxStateBytes {
		return nil, errors.New("invalid session file")
	}
	f, err := os.Open(path) // #nosec G304 -- explicit caller-selected session file, identity and size checked below
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) {
		return nil, errors.New("session file changed during open")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxStateBytes+1))
	if err != nil || len(data) > maxStateBytes {
		return nil, errors.New("cannot read bounded session state")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var state SessionState
	if err := dec.Decode(&state); err != nil {
		return nil, fmt.Errorf("decode state: %w", err)
	}
	if dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("unexpected trailing session data")
	}
	if _, err := validateState(&state); err != nil {
		return nil, err
	}
	return &state, nil
}
