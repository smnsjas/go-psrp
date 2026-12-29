package client

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/smnsjas/go-psrp/wsman"
)

// DisconnectedPipeline represents a pipeline within a disconnected session.
type DisconnectedPipeline struct {
	CommandID string
}

// DisconnectedSession represents a disconnected PowerShell session that can be reconnected.
type DisconnectedSession struct {
	ShellID   string
	Name      string
	State     string
	Owner     string
	Pipelines []DisconnectedPipeline
}

// A cleanup candidate must be identified by the server, never by the caller alone.
func (c *Client) disconnected(ctx context.Context) ([]wsman.EnumerateShell, error) {
	c.mu.Lock()
	wc, backend, uri := c.wsman, c.backend, c.buildResourceURI()
	c.mu.Unlock()
	if wc == nil {
		return nil, errors.New("session enumeration requires WSMan")
	}
	shells, err := wc.Enumerate(ctx)
	if err != nil {
		return nil, fmt.Errorf("enumerate shells: %w", err)
	}
	var self string
	if backend != nil {
		self = backend.ShellID()
	}
	seen := make(map[string]bool, len(shells))
	var candidates []wsman.EnumerateShell
	for _, sh := range shells {
		id := strings.ToUpper(strings.TrimSpace(sh.ShellID))
		if _, err := parseID(sh.ShellID); err != nil {
			continue
		}
		if seen[id] {
			return nil, errors.New("ambiguous shell enumeration: duplicate shell ID")
		}
		seen[id] = true
		if strings.EqualFold(id, self) || !strings.EqualFold(strings.TrimSpace(sh.State), "Disconnected") || !strings.EqualFold(sh.ResourceURI, uri) {
			continue
		}
		candidates = append(candidates, sh)
	}
	return candidates, nil
}

// ListDisconnectedSessions lists only positively disconnected shells for this endpoint.
func (c *Client) ListDisconnectedSessions(ctx context.Context) ([]DisconnectedSession, error) {
	ctx, finish, err := c.beginWSManOperation(ctx)
	if err != nil {
		return nil, err
	}
	defer finish()
	shells, err := c.disconnected(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]DisconnectedSession, 0, len(shells))
	for _, sh := range shells {
		ids, err := c.wsman.EnumerateCommands(ctx, sh.ShellID)
		if err != nil {
			return nil, fmt.Errorf("enumerate commands for %s: %w", sh.ShellID, err)
		}
		s := DisconnectedSession{ShellID: sh.ShellID, Name: sh.Name, State: sh.State, Owner: sh.Owner}
		for _, id := range ids {
			s.Pipelines = append(s.Pipelines, DisconnectedPipeline{CommandID: id})
		}
		out = append(out, s)
	}
	return out, nil
}

// RemoveDisconnectedSession rechecks the live state immediately before deletion.
// WSMan does not provide an atomic compare-and-delete for shell state.
func (c *Client) RemoveDisconnectedSession(ctx context.Context, s DisconnectedSession) error {
	if _, err := parseID(s.ShellID); err != nil || strings.TrimSpace(s.Owner) == "" || !strings.EqualFold(strings.TrimSpace(s.State), "Disconnected") {
		return errors.New("refusing to remove an unidentified or active shell")
	}
	ctx, finish, err := c.beginWSManOperation(ctx)
	if err != nil {
		return err
	}
	defer finish()
	shells, err := c.disconnected(ctx)
	if err != nil {
		return err
	}
	for _, sh := range shells {
		if !strings.EqualFold(sh.ShellID, s.ShellID) || sh.Owner != s.Owner {
			continue
		}
		epr := &wsman.EndpointReference{ResourceURI: sh.ResourceURI, Selectors: []wsman.Selector{{Name: "ShellId", Value: sh.ShellID}}}
		if err := c.wsman.Delete(ctx, epr); err != nil {
			return fmt.Errorf("delete disconnected session: %w", err)
		}
		return nil
	}
	return errors.New("refusing to remove shell: no matching disconnected session")
}
