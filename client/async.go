package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrp/powershell"
	"github.com/smnsjas/go-psrp/wsman"
	"github.com/smnsjas/go-psrpcore/pipeline"
	"github.com/smnsjas/go-psrpcore/runspace"
)

type asyncJob struct {
	commandID string
	outputID  string
	reading   bool
	reader    io.Reader
	cleanup   func()
}

// PendingPipelineCount reports how many async jobs are still available for
// recovery, including jobs whose first receive attempt failed before any data.
func (c *Client) PendingPipelineCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.jobs)
}

// ExecuteAsync returns the PSRP pipeline ID. SaveState retains the server's
// command mapping for a new client. Only the startup operation uses ctx.
func (c *Client) ExecuteAsync(ctx context.Context, script string) (string, error) {
	c.mu.Lock()
	if c.closed || !c.connectionHealthyLocked() {
		c.mu.Unlock()
		return "", ErrNotConnected
	}
	session := c.session
	c.operations.Add(1)
	c.mu.Unlock()
	defer c.operations.Done()
	ctx, cancel := withSession(ctx, session)
	defer cancel()
	if c.IsHvSocket() {
		return c.launchDetached(ctx, script, session)
	}
	pl, reader, cleanup, err := c.startPipeline(ctx, script)
	if err != nil {
		return "", err
	}
	id := pl.ID().String()
	job := &asyncJob{commandID: id, reader: reader, cleanup: cleanup}
	if t, ok := reader.(*powershell.WSManTransport); ok {
		job.commandID = t.CommandID()
	}
	if err = pl.CloseInput(ctx); err == nil {
		err = c.rememberJob(session, id, job)
	}
	if err != nil {
		pl.Fail(err)
		if cleanup != nil {
			cleanup()
		}
		return "", fmt.Errorf("%w: async pipeline: %w", ErrOutcomeUnknown, err)
	}
	return id, nil
}

func (c *Client) rememberJob(session context.Context, id string, job *asyncJob) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || !c.connected || c.session != session {
		return ErrNotConnected
	}
	if c.jobs == nil {
		c.jobs = make(map[string]*asyncJob)
	}
	c.jobs[id] = job
	return nil
}

// recoveryReader records whether we have consumed any of the PSRP stream.
// An interrupted first poll preserves the original mapping. A server
// fault is terminal even before any output arrives.
type recoveryReader struct {
	io.Reader
	started bool
}

func (r *recoveryReader) Read(b []byte) (int, error) {
	n, err := r.Reader.Read(b)
	var corrupt *wsman.StreamDecodeError
	if n > 0 || errors.As(err, &corrupt) || wsman.IsFault(err) {
		r.started = true
	}
	return n, err
}

// RecoverPipelineOutput consumes a known job once. After the first bytes arrive,
// errors can indicate partial output. A transport interruption before any local bytes keeps
// the job available, but a lost server reply can still mean missing output.
// Callers must treat ErrOutcomeUnknown as an indeterminate result.
func (c *Client) RecoverPipelineOutput(ctx context.Context, shellID, commandID string) (*Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	id, err := parseID(commandID)
	if err != nil {
		return nil, errors.New("invalid pipeline ID")
	}
	key := id.String()
	c.mu.Lock()
	job := c.jobs[key]
	pool, backend, session := c.psrpPool, c.backend, c.session
	if c.closed || !c.connectionHealthyLocked() || pool == nil || backend == nil {
		c.mu.Unlock()
		return nil, ErrNotConnected
	}
	if job == nil || job.reading {
		c.mu.Unlock()
		return nil, errors.New("unknown pipeline or recovery already in progress")
	}
	c.operations.Add(1)
	defer c.operations.Done()
	job.reading = true
	c.mu.Unlock()
	ctx, cancel := withSession(ctx, session)
	defer cancel()
	var consumed bool
	defer func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		job.reading = false
		if consumed && c.jobs[key] == job {
			delete(c.jobs, key)
		}
	}()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	result, consumed, err := c.consumeRecoveredJob(ctx, cancel, pool, backend, job, id, shellID)
	return result, err
}

func (c *Client) consumeRecoveredJob(ctx context.Context, cancel context.CancelFunc, pool *runspace.Pool, backend powershell.RunspaceBackend, job *asyncJob, id uuid.UUID, shellID string) (*Result, bool, error) {
	if c.IsHvSocket() {
		if job.outputID != id.String() {
			return nil, false, errors.New("invalid detached job identity")
		}
		result, err := c.recoverDetached(ctx, id)
		return result, err == nil, err
	}
	pl, err := c.prepareRecoveryPipeline(ctx, pool, backend, job, id, shellID)
	if err != nil {
		return nil, false, err
	}
	tracked := &recoveryReader{Reader: job.reader}
	join := c.receive(ctx, tracked, pl, pool)
	sr := c.watchPipeline(ctx, pl, func() {
		cancel()
		join()
		if tracked.started && job.cleanup != nil {
			job.cleanup()
		}
	})
	result, err := c.collect(sr)
	return result, tracked.started, err
}

func (c *Client) prepareRecoveryPipeline(ctx context.Context, pool *runspace.Pool, backend powershell.RunspaceBackend, job *asyncJob, id uuid.UUID, shellID string) (*pipeline.Pipeline, error) {
	if job.commandID == "" || shellID == "" || !strings.EqualFold(shellID, backend.ShellID()) {
		return nil, errors.New("recovery shell or command mismatch")
	}
	if wb, ok := backend.(*powershell.WSManBackend); ok {
		if err := c.attachJob(ctx, wb, job, id); err != nil {
			return nil, err
		}
	}
	if job.reader == nil {
		return nil, errors.New("no output reader for command")
	}
	if pl, ok := pool.Pipeline(id); ok {
		return pl, nil
	}
	pl := pipeline.NewWithID(pool, pool.ID(), id)
	c.configurePipeline(pl)
	if err := pool.AdoptPipeline(pl); err != nil {
		pl.Cancel()
		return nil, err
	}
	return pl, nil
}

// A restored command needs one Connect. A same-client command and a failed
// first poll already have the right transport and just need a fresh context.
func (c *Client) attachJob(ctx context.Context, wb *powershell.WSManBackend, job *asyncJob, id uuid.UUID) error {
	t, ok := job.reader.(*powershell.WSManTransport)
	if !ok {
		pool, ok := wb.Transport().(*powershell.WSManTransport)
		if !ok || pool == nil {
			return errors.New("missing WSMan pool transport")
		}
		epr := wb.EPR()
		if err := c.wsman.ConnectCommand(ctx, wb.ShellID(), epr.ResourceURI, job.commandID); err != nil {
			return fmt.Errorf("attach saved command: %w", err)
		}
		// Host replies travel through the pool's pr stream, including after
		// reattachment. Keep the route across an interrupted first poll.
		pool.RegisterPipeline(id, job.commandID)
		t = powershell.NewWSManTransport(c.wsman, epr, job.commandID)
		job.reader = t
		job.cleanup = func() {
			pool.UnregisterPipeline(id)
			cleanupCtx, stop := cleanupContext(ctx)
			defer stop()
			_ = c.wsman.Signal(cleanupCtx, epr, job.commandID, wsman.SignalTerminate)
		}
	}
	t.SetContext(ctx)
	return nil
}
