package client

import (
	"context"
	"math"
	"time"
)

// A client owns one monitor until Disconnect or Close. Only the monitor
// starts automatic attempts, and each published session gets one budget.
type reconnectManager struct {
	client *Client
	policy ReconnectPolicy
	cancel context.CancelFunc
	done   chan struct{}
	// Non-nil once the current session has used its attempt budget.
	// Publishing a replacement interrupts any remaining backoff under client.mu.
	cancelAttempts context.CancelFunc
}

func newReconnectManager(c *Client, policy ReconnectPolicy) *reconnectManager {
	defaults := DefaultReconnectPolicy()
	if policy.InitialDelay <= 0 {
		policy.InitialDelay = defaults.InitialDelay
	}
	if policy.MaxDelay <= 0 {
		policy.MaxDelay = defaults.MaxDelay
	}
	return &reconnectManager{client: c, policy: policy}
}

func (rm *reconnectManager) start() {
	ctx, cancel := context.WithCancel(context.Background())
	rm.cancel = cancel
	rm.done = make(chan struct{})
	go rm.loop(ctx)
}

func (rm *reconnectManager) stop() {
	rm.cancel()
	<-rm.done
}

func (rm *reconnectManager) loop(ctx context.Context) {
	defer close(rm.done)
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if rm.client.Health() == HealthUnhealthy {
				rm.repair(ctx)
			}
		}
	}
}

func (rm *reconnectManager) repair(ctx context.Context) {
	c := rm.client
	c.mu.Lock()
	if c.closed || c.reconnectMgr != rm || rm.cancelAttempts != nil || c.connectionHealthyLocked() {
		c.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	rm.cancelAttempts = cancel
	logger := c.securityLogger
	shellID := c.backend.ShellID()
	c.mu.Unlock()
	if logger != nil {
		logger.LogReconnection(SubtypeReconnAttempt, OutcomeAttempt, SeverityInfo, nil)
	}

	err := rm.attemptReconnectWithBackoff(ctx, shellID)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		c.logError("Reconnect: all attempts failed (%T)", err)
		if logger != nil {
			logger.LogReconnection(SubtypeReconnExhausted, OutcomeFailure, SeverityError, map[string]any{detailFailed: true})
		}
		return
	}
	c.logInfo("Reconnect: successfully reconnected")
	if logger != nil {
		logger.LogReconnection(SubtypeReconnSuccess, OutcomeSuccess, SeverityInfo, nil)
	}
}

func (rm *reconnectManager) attemptReconnectWithBackoff(ctx context.Context, shellID string) error {
	delay := min(rm.policy.InitialDelay, rm.policy.MaxDelay)
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		op, cancel := context.WithTimeout(ctx, rm.client.config.Timeout)
		err := rm.client.reconnect(op, shellID, rm)
		cancel()
		if err == nil || attempt == rm.policy.MaxAttempts {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rm.client.logWarn("Reconnect: attempt %d failed (%T)", attempt, err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(rm.calculateBackoff(delay)):
		}
		delay = cappedDelay(float64(delay)*2, rm.policy.MaxDelay)
	}
}

func (rm *reconnectManager) calculateBackoff(delay time.Duration) time.Duration {
	jitter := rm.policy.Jitter
	if jitter <= 0 || jitter > 1 || math.IsNaN(jitter) {
		return min(delay, rm.policy.MaxDelay)
	}
	return cappedDelay(float64(delay)*(1+cryptoRandFloat64()*jitter), rm.policy.MaxDelay)
}
