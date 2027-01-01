package client

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrp/powershell"
	"github.com/smnsjas/go-psrpcore/runspace"
)

func failingReconnectClient(t *testing.T, policy ReconnectPolicy) (*Client, *atomic.Int32) {
	t.Helper()
	var attempts atomic.Int32
	c := &Client{config: DefaultConfig()}
	c.config.Reconnect = policy
	c.backendFactory = func() (powershell.RunspaceBackend, error) {
		return &MockBackend{
			ShellIDFunc: uuid.NewString,
			InitFunc:    func(_ context.Context, p *runspace.Pool) error { p.ResumeOpened(); return nil },
			ReattachFunc: func(context.Context, *runspace.Pool, string) error {
				attempts.Add(1)
				return errors.New("unavailable")
			},
		}, nil
	}
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c, &attempts
}

func TestReconnectLimitPerSession(t *testing.T) {
	for _, tc := range []struct {
		name  string
		limit int
		delay time.Duration
		want  int32
	}{
		{"exhausted", 2, time.Millisecond, 2},
		{"manual recovery during backoff", 0, time.Hour, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, attempts := failingReconnectClient(t, ReconnectPolicy{Enabled: true, MaxAttempts: tc.limit, InitialDelay: tc.delay, MaxDelay: tc.delay})
				for session := int32(1); session <= 2; session++ {
					if err := c.Connect(t.Context()); err != nil {
						t.Fatal(err)
					}
					c.mu.Lock()
					c.needsRepair = true
					c.mu.Unlock()
					time.Sleep(3 * time.Second)
					synctest.Wait()
					if got := attempts.Load(); got != session*tc.want {
						t.Fatalf("after session %d got %d reconnect attempts, want %d", session, got, session*tc.want)
					}
				}
			})
		})
	}
}

func TestDefaultReconnectPolicy(t *testing.T) {
	policy := DefaultReconnectPolicy()

	if policy.Enabled {
		t.Error("DefaultReconnectPolicy should have Enabled=false (opt-in)")
	}
	if policy.MaxAttempts != 5 {
		t.Errorf("Expected MaxAttempts=5, got %d", policy.MaxAttempts)
	}
	if policy.InitialDelay != 1*time.Second {
		t.Errorf("Expected InitialDelay=1s, got %v", policy.InitialDelay)
	}
	if policy.MaxDelay != 30*time.Second {
		t.Errorf("Expected MaxDelay=30s, got %v", policy.MaxDelay)
	}
	if policy.Jitter != 0.2 {
		t.Errorf("Expected Jitter=0.2, got %v", policy.Jitter)
	}
}

func TestReconnectManager_BackoffCalculation(t *testing.T) {
	policy := ReconnectPolicy{
		Enabled:      true,
		MaxAttempts:  3,
		InitialDelay: 100 * time.Millisecond,
		MaxDelay:     1 * time.Second,
		Jitter:       0.0, // No jitter for deterministic test
	}

	rm := newReconnectManager(nil, policy)

	// Test base delay calculation (no jitter)
	delay := rm.calculateBackoff(100 * time.Millisecond)
	if delay != 100*time.Millisecond {
		t.Errorf("Expected 100ms with no jitter, got %v", delay)
	}
}

func TestReconnectManager_BackoffWithJitter(t *testing.T) {
	policy := ReconnectPolicy{
		Enabled:      true,
		MaxAttempts:  3,
		InitialDelay: 100 * time.Millisecond,
		MaxDelay:     1 * time.Second,
		Jitter:       0.5, // 50% jitter
	}

	rm := newReconnectManager(nil, policy)

	// With 50% jitter, delay should be between 100ms and 150ms
	for i := 0; i < 10; i++ {
		delay := rm.calculateBackoff(100 * time.Millisecond)
		if delay < 100*time.Millisecond || delay > 150*time.Millisecond {
			t.Errorf("Delay %v outside expected range [100ms, 150ms]", delay)
		}
	}
}

func TestReconnectDelayLimit(t *testing.T) {
	rm := newReconnectManager(nil, ReconnectPolicy{Jitter: 1, MaxDelay: time.Second})
	if got := rm.calculateBackoff(2 * time.Second); got != time.Second {
		t.Fatalf("delay = %v", got)
	}
}
