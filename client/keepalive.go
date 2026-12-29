package client

import (
	"cmp"
	"context"
	"time"

	"github.com/smnsjas/go-psrpcore/runspace"
)

// startKeepaliveLocked binds the worker to the published session. The caller holds c.mu.
func (c *Client) startKeepaliveLocked() {
	interval := c.config.KeepAliveInterval
	if interval <= 0 || c.keepAliveCancel != nil || c.psrpPool == nil {
		return
	}
	ctx, cancel := withSession(context.Background(), c.session)
	c.keepAliveCancel = cancel
	pool := c.psrpPool
	timeout := cmp.Or(c.config.KeepAliveTimeout, 10*time.Second)
	limit := cmp.Or(c.config.KeepAliveFailureLimit, 3)
	c.keepAliveWg.Go(func() {
		defer cancel()
		c.keepaliveLoop(ctx, pool, interval, timeout, limit)
	})
}

func (c *Client) stopKeepaliveAndWait() {
	c.mu.Lock()
	cancel := c.keepAliveCancel
	c.keepAliveCancel = nil
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	c.keepAliveWg.Wait()
}

func (c *Client) keepaliveLoop(ctx context.Context, pool *runspace.Pool, interval, timeout time.Duration, limit int) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	failures := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		// Only one probe may be outstanding. A zero count is a live, busy peer.
		c.logf("Sending keepalive (GET_AVAILABLE_RUNSPACES)")
		probe, cancel := context.WithTimeout(ctx, timeout)
		_, err := pool.QueryAvailableRunspaces(probe)
		cancel()
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			failures = 0
			continue
		}
		failures++
		c.logWarn("Keepalive failed (%d/%d, %T)", failures, limit, err)
		if failures >= limit {
			c.retireStalledSession(ctx, pool)
			return
		}
	}
}

// Never wait for the keepalive worker from within itself. Closing the socket
// interrupts blocked I/O. Normal recovery or explicit Close owns full teardown.
func (c *Client) retireStalledSession(ctx context.Context, pool *runspace.Pool) {
	c.mu.Lock()
	if ctx.Err() != nil || c.closed || !c.connected || c.psrpPool != pool {
		c.mu.Unlock()
		return
	}
	c.needsRepair = true
	backend, endSession := c.backend, c.endSession
	c.mu.Unlock()

	if backend != nil {
		clean, cancel := cleanupContext(ctx)
		defer cancel()
		if err := backend.Close(clean); err != nil {
			c.logWarn("Closing unresponsive PowerShell Direct transport failed (%T)", err)
		}
	}
	if endSession != nil {
		endSession()
	}
}
