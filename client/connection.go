package client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrp/powershell"
	"github.com/smnsjas/go-psrp/wsman"
	"github.com/smnsjas/go-psrpcore/runspace"
)

type connectionRequest struct {
	restore   bool
	poolID    uuid.UUID
	shell     string
	manager   *reconnectManager
	messageID uint64
	jobs      map[string]*asyncJob
}

func (c *Client) connectInternal(ctx context.Context) error {
	return c.establish(ctx, connectionRequest{})
}

// Reconnect negotiates a fresh local pool with an existing shell.
func (c *Client) Reconnect(ctx context.Context, shellID string) error {
	return c.reconnect(ctx, shellID, nil)
}

func (c *Client) reconnect(ctx context.Context, shellID string, manager *reconnectManager) error {
	if !c.IsHvSocket() {
		if _, err := parseID(shellID); err != nil {
			return errors.New("invalid shell ID")
		}
	}
	return c.establish(ctx, connectionRequest{manager: manager, restore: true, shell: shellID})
}

func (c *Client) newBackend(id uuid.UUID) (powershell.RunspaceBackend, error) {
	if c.backendFactory != nil {
		return c.backendFactory()
	}
	if c.IsHvSocket() {
		vm, err := parseID(c.config.VMID)
		if err != nil {
			return nil, err
		}
		b := powershell.NewHvSocketBackend(vm, c.config.Domain, c.config.Username, c.config.Password, c.config.ConfigurationName, id)
		if err := b.SetOptions(c.config.HvSocketOptions); err != nil {
			return nil, err
		}
		return b, nil
	}
	if c.wsman == nil {
		return nil, errors.New("missing WSMan client")
	}
	b := powershell.NewWSManBackend(c.wsman, powershell.NewWSManTransport(c.wsman, nil, ""))
	if c.poolReader != nil {
		b.SetPoolReceiver(c.poolReader)
	}
	b.SetResourceURI(c.buildResourceURI())
	b.SetIdleTimeout(c.config.IdleTimeout)
	return b, nil
}

func (c *Client) openPool(ctx context.Context, b powershell.RunspaceBackend, r connectionRequest, logger *slog.Logger) (*runspace.Pool, error) {
	if err := b.Connect(ctx); err != nil {
		return nil, fmt.Errorf("connect backend: %w", err)
	}
	pool := runspace.New(b.Transport(), r.poolID)
	if c.config.Host != nil {
		if err := pool.SetHost(c.config.Host); err != nil {
			return nil, err
		}
	}
	if logger != nil {
		if err := pool.SetSlogLogger(logger); err != nil {
			return nil, err
		}
	}
	if err := pool.SetMaxRunspaces(max(1, c.config.MaxRunspaces)); err != nil {
		return nil, err
	}
	if err := pool.SetPipelineChannelCapacity(c.config.PipelineChannelCapacity); err != nil {
		return nil, err
	}
	if limit := c.config.MaxMessageBytes; limit > 0 {
		if err := pool.SetMaxReassembledBytes(limit); err != nil {
			return nil, err
		}
	}
	pool.SetMessageID(r.messageID)
	var err error
	if r.restore && !c.IsHvSocket() {
		err = b.Reattach(ctx, pool, r.shell)
	} else {
		err = b.Init(ctx, pool)
	}
	if err != nil {
		return nil, fmt.Errorf("negotiate pool: %w", err)
	}
	if pool.State() != runspace.StateOpened {
		return nil, errors.New("handshake did not open pool")
	}
	return pool, nil
}

// prepareConnectionLocked returns false for an already healthy connection.
// For a restored state the caller has already supplied a validated pool ID.
func (c *Client) prepareConnectionLocked(r *connectionRequest) (bool, error) {
	if c.closed {
		return false, errors.New("client is closed")
	}
	if r.manager != nil && (r.manager != c.reconnectMgr || r.manager.cancelAttempts == nil) {
		return false, context.Canceled
	}
	if c.connectionHealthyLocked() {
		if r.restore {
			return false, errors.New("session already connected")
		}
		return false, nil
	}
	resumeLocal := r.restore && r.jobs == nil
	if resumeLocal && !c.IsHvSocket() && c.poolID == uuid.Nil {
		return false, errors.New("reconnect requires the original pool ID")
	}
	if r.poolID == uuid.Nil {
		if resumeLocal || c.psrpPool == nil {
			r.poolID = c.poolID
		}
		if r.poolID == uuid.Nil {
			r.poolID = uuid.New()
		}
	}
	return true, nil
}

func (c *Client) connectionHealthyLocked() bool {
	return c.connected && !c.needsRepair && (c.psrpPool == nil || c.psrpPool.State() == runspace.StateOpened)
}

// establish stages the handshake without holding mu. Close may cancel setup
// before waiting for lifecycle, and no half-initialized pool becomes visible.
func (c *Client) establish(ctx context.Context, r connectionRequest) (err error) {
	c.lifecycle.Lock()
	defer c.lifecycle.Unlock()
	c.mu.Lock()
	proceed, err := c.prepareConnectionLocked(&r)
	if !proceed {
		c.mu.Unlock()
		return err
	}
	if c.endSession != nil {
		c.endSession()
	}
	previous, previousPool := c.backend, c.psrpPool
	c.connected = false
	c.ensureLogger()
	logger := c.slogLogger
	target := c.endpoint
	if c.IsHvSocket() {
		target = "hvsocket://" + c.config.VMID
	}
	security := NewSecurityLogger(logger, c.config.Username, target)
	timeout := c.config.RunspaceOpenTimeout
	if timeout <= 0 {
		timeout = time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	c.setupCancel = cancel
	c.mu.Unlock()
	defer func() {
		cancel()
		c.mu.Lock()
		c.setupCancel = nil
		c.mu.Unlock()
		if err != nil {
			security.LogConnection(SubtypeConnFailed, OutcomeFailure, SeverityError, nil)
		}
	}()
	c.drainSession(ctx, previous, &r)
	if previousPool != nil && previousPool.State() == runspace.StateDisconnected {
		// Retire local state only. The detached remote shell survives.
		_ = previousPool.Close(ctx)
	}
	security.LogConnection("attempt", OutcomeAttempt, SeverityInfo, nil)
	if err = ctx.Err(); err != nil {
		return err
	}
	if err := c.openAndPublishSession(ctx, r, logger, security); err != nil {
		return err
	}
	security.LogConnection(SubtypeConnEstablished, OutcomeSuccess, SeverityInfo, map[string]any{
		detailPoolID: r.poolID.String(), detailTransport: c.config.Transport.String(),
	})
	security.LogSession(SubtypeSessionOpened, OutcomeSuccess, SeverityInfo, nil)
	return nil
}

func (c *Client) openAndPublishSession(ctx context.Context, r connectionRequest, logger *slog.Logger, security *SecurityLogger) error {
	b, err := c.newBackend(r.poolID)
	if err != nil {
		return err
	}
	if r.restore && c.wsman != nil {
		// A full Connect represents a new WSMan client. SessionId from the old
		// client belongs to the lighter Reconnect exchange, which we do not use.
		c.SetSessionID("uuid:" + strings.ToUpper(uuid.NewString()))
	}
	pool, err := c.openPool(ctx, b, r, logger)
	if err == nil {
		err = c.publishSession(ctx, r, b, pool, security)
	}
	// If Close or cancellation wins after reattachment, detach the shell
	// so the owner can resume it. Never delete an existing shell here.
	if err != nil && r.restore && pool != nil {
		if wb, ok := b.(*powershell.WSManBackend); ok {
			clean, stop := cleanupContext(ctx)
			defer stop()
			return errors.Join(err, wb.Disconnect(clean))
		}
	}
	if err != nil && (!r.restore || c.IsHvSocket()) {
		clean, stop := cleanupContext(ctx)
		defer stop()
		if e := b.Close(clean); e != nil && !errors.Is(e, powershell.ErrPoolNotOpened) {
			err = errors.Join(err, e)
		}
	}
	return err
}

func (c *Client) drainSession(ctx context.Context, previous powershell.RunspaceBackend, r *connectionRequest) {
	c.stopKeepaliveAndWait()
	// No new operations can start while connected is false. Finish old reads
	// before taking the recovery snapshot or changing the WSMan session ID.
	c.operations.Wait()
	_ = c.stopPoolReceiver(ctx)
	if r.restore && r.jobs == nil {
		c.mu.Lock()
		if c.psrpPool != nil {
			r.messageID = c.psrpPool.CurrentMessageID()
		}
		r.jobs = make(map[string]*asyncJob, len(c.jobs))
		for id, job := range c.jobs {
			r.jobs[id] = &asyncJob{commandID: job.commandID, outputID: job.outputID}
		}
		c.mu.Unlock()
	}
	if previous != nil && c.IsHvSocket() {
		clean, stop := cleanupContext(ctx)
		_ = previous.Close(clean)
		stop()
	}
}

func (c *Client) publishSession(ctx context.Context, r connectionRequest, b powershell.RunspaceBackend, pool *runspace.Pool, security *SecurityLogger) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.closed {
		return errors.New("closed during connection")
	}
	if _, ok := b.(*powershell.WSManBackend); ok && c.poolReader != nil {
		if err := c.startPoolReceiver(pool, b); err != nil {
			return err
		}
	}
	c.backend, c.psrpPool, c.poolID, c.securityLogger = b, pool, r.poolID, security
	c.session, c.endSession = context.WithCancel(context.Background())
	c.jobs = r.jobs
	c.connected = true
	c.needsRepair = false
	if c.semaphore == nil {
		c.semaphore = newPoolSemaphore(max(1, c.config.MaxRunspaces), c.config.MaxQueueSize, c.config.Timeout)
	}
	if b.SupportsPSRPKeepalive() {
		pool.InitializeAvailabilityIfNeeded()
		pool.StartDispatchLoop()
		c.startKeepaliveLocked()
	}
	if rm := c.reconnectMgr; rm != nil && rm.cancelAttempts != nil {
		if r.manager == nil {
			rm.cancelAttempts()
		}
		rm.cancelAttempts = nil
	}
	if c.config.Reconnect.Enabled && c.reconnectMgr == nil {
		c.reconnectMgr = newReconnectManager(c, c.config.Reconnect)
		c.reconnectMgr.start()
	}
	return nil
}

// WSMan-only operations share the client's lifetime without opening a pool.
func (c *Client) beginWSManOperation(ctx context.Context) (context.Context, func(), error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.wsman == nil {
		return nil, nil, ErrNotConnected
	}
	op, finish := c.trackWSManLocked(ctx)
	return op, finish, nil
}

func (c *Client) trackWSManLocked(ctx context.Context) (context.Context, func()) {
	if c.wsmanLifetime == nil {
		c.wsmanLifetime, c.wsmanCancel = context.WithCancel(context.Background())
	}
	c.wsmanOperations.Add(1)
	op, cancel := withSession(ctx, c.wsmanLifetime)
	return op, func() {
		cancel()
		c.wsmanOperations.Done()
	}
}

// Disconnect preserves the remote WSMan session and detached job metadata.
func (c *Client) Disconnect(ctx context.Context) error {
	c.lifecycle.Lock()
	c.mu.Lock()
	if c.closed || !c.connectionHealthyLocked() || c.backend == nil || c.psrpPool == nil {
		c.mu.Unlock()
		c.lifecycle.Unlock()
		return ErrNotConnected
	}
	backend, pool := c.backend, c.psrpPool
	c.connected = false
	c.mu.Unlock()
	var err error
	if wb, ok := backend.(*powershell.WSManBackend); ok {
		err = wb.Disconnect(ctx)
	}
	if err == nil {
		err = pool.Disconnect()
	}
	// A SOAP fault targets the pool (MS-PSRP 3.1.5.3.13). A local
	// cancellation or transport error does not confirm a remote failure.
	fault := wsman.IsFault(err)
	if fault {
		pool.Fail(err)
	}
	c.mu.Lock()
	if err != nil && !fault {
		c.connected = !c.closed
		c.mu.Unlock()
		c.lifecycle.Unlock()
		return err
	}
	if c.endSession != nil {
		c.endSession()
	}
	rm := c.reconnectMgr
	c.reconnectMgr = nil
	c.mu.Unlock()
	c.stopKeepaliveAndWait()
	c.joinPoolReceiver()
	if fault {
		c.operations.Wait()
		cleanup, cancel := cleanupContext(ctx)
		err = errors.Join(err, backend.Close(cleanup))
		cancel()
	}
	c.lifecycle.Unlock()
	if rm != nil {
		rm.stop()
	}
	return err
}

// Close releases the pool, backend and authentication resources.
func (c *Client) Close(ctx context.Context) error {
	return c.CloseWithStrategy(ctx, CloseStrategyGraceful)
}

// CloseWithStrategy always stops local operations, including blocked commands.
func (c *Client) CloseWithStrategy(ctx context.Context, strategy CloseStrategy) error {
	c.mu.Lock()
	if c.closed {
		done := c.closeDone
		c.mu.Unlock()
		if done != nil {
			select {
			case <-done:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		c.mu.Lock()
		err := c.closeErr
		c.mu.Unlock()
		return err
	}
	c.closeDone = make(chan struct{})
	c.closed = true
	if strategy == CloseStrategyForce && c.transport != nil {
		// Cleanup callbacks may use an independent timeout. Shut the request
		// gate before cancellation, then release auth after all users exit.
		c.transport.StopRequests()
	}
	if c.wsmanCancel != nil {
		c.wsmanCancel()
	}
	if c.setupCancel != nil {
		c.setupCancel()
	}
	endSession := c.endSession
	// Close the socket before canceling local pipelines so abort callbacks
	// cannot write a stop packet during a forced shutdown.
	forceSocket := strategy == CloseStrategyForce && c.IsHvSocket() && c.backend != nil
	backend := c.backend
	rm := c.reconnectMgr
	c.reconnectMgr = nil
	c.mu.Unlock()
	var err error
	if forceSocket {
		err = backend.Close(ctx)
	}
	if endSession != nil {
		endSession()
	}
	if rm != nil {
		rm.stop()
	}
	err = c.closeResources(ctx, strategy, err)
	c.mu.Lock()
	c.closeErr = err
	close(c.closeDone)
	c.mu.Unlock()
	return err
}

func (c *Client) closeResources(ctx context.Context, strategy CloseStrategy, err error) error {
	c.lifecycle.Lock()
	defer c.lifecycle.Unlock()
	c.stopKeepaliveAndWait()
	c.mu.Lock()
	pool, b, active, security := c.psrpPool, c.backend, c.connected, c.securityLogger
	c.connected = false
	c.mu.Unlock()
	c.operations.Wait()
	c.wsmanOperations.Wait()
	ctx, cancel := cleanupContext(ctx)
	defer cancel()
	if pool != nil {
		err = errors.Join(err, c.closePool(ctx, pool, active && strategy != CloseStrategyForce))
	}
	if b != nil && strategy != CloseStrategyForce && (c.IsHvSocket() || active) {
		err = errors.Join(err, b.Close(ctx))
	}
	if c.poolReader != nil {
		err = errors.Join(err, c.poolReader.Close())
	}
	if c.wsman != nil {
		err = errors.Join(err, c.wsman.Close())
	}
	if security != nil {
		if err == nil {
			security.LogConnection(SubtypeConnClosed, OutcomeSuccess, SeverityInfo, nil)
		} else {
			security.LogConnection(SubtypeConnClosed, OutcomeFailure, SeverityError, nil)
		}
	}
	return err
}

func (c *Client) closePool(ctx context.Context, pool *runspace.Pool, graceful bool) error {
	for _, id := range pool.GetActivePipelineIDs() {
		if pl, ok := pool.Pipeline(id); ok {
			pl.Cancel()
		}
	}
	if c.receiverDone != nil {
		return c.stopPoolReceiver(ctx)
	}
	if pool.State() == runspace.StateDisconnected || (graceful && pool.State() == runspace.StateOpened) {
		return pool.Close(ctx)
	}
	return nil
}
