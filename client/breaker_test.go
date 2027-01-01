package client

import (
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestCircuitBreakerSingleProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cb := NewCircuitBreaker(&CircuitBreakerPolicy{
			Enabled: true, FailureThreshold: 1, ResetTimeout: time.Second,
		})
		// The first call is still in flight when a later failure opens the circuit.
		late, probe := make(chan struct{}), make(chan struct{})
		go func() { _ = cb.Execute(func() error { <-late; return nil }) }()
		synctest.Wait()
		_ = cb.Execute(func() error { return errors.New("offline") })
		time.Sleep(2 * time.Second)
		go func() { _ = cb.Execute(func() error { <-probe; return nil }) }()
		synctest.Wait()
		if err := cb.Execute(func() error { return nil }); err != ErrCircuitOpen {
			t.Errorf("overlapping probe returned %v", err)
		}
		close(late)
		synctest.Wait()
		if cb.State() != StateHalfOpen {
			t.Error("old success closed the circuit")
		}
		close(probe)
		synctest.Wait()
		if cb.State() != StateClosed {
			t.Error("probe did not close the circuit")
		}
	})
}

func TestCircuitBreakerDefaults(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cb := NewCircuitBreaker(&CircuitBreakerPolicy{Enabled: true})
		for i := 1; i <= 5; i++ {
			_ = cb.Execute(func() error { return errors.New("offline") })
			if i < 5 && cb.State() != StateClosed {
				t.Fatalf("opened on failure %d", i)
			}
		}
		if cb.State() != StateOpen {
			t.Fatal("did not open on fifth failure")
		}
		time.Sleep(29 * time.Second)
		if err := cb.Execute(func() error { return nil }); err != ErrCircuitOpen {
			t.Fatal("reset too soon")
		}
		time.Sleep(time.Second)
		if err := cb.Execute(func() error { return nil }); err != nil {
			t.Fatalf("reset at timeout: %v", err)
		}
	})
}

func TestCircuitBreaker_StateTransitions(t *testing.T) {
	// Create mock clock
	mc := newMockClock(time.Now())

	policy := &CircuitBreakerPolicy{
		Enabled:          true,
		FailureThreshold: 2,
		ResetTimeout:     100 * time.Millisecond,
	}
	cb := NewCircuitBreaker(policy)
	cb.clock = mc // Inject mock clock

	// 1. Initial State: Closed
	if state := cb.State(); state != StateClosed {
		t.Errorf("Initial state = %v, want Closed", state)
	}

	// 2. Success doesn't change state
	err := cb.Execute(func() error { return nil })
	if err != nil {
		t.Errorf("Execute(success) error = %v", err)
	}
	if state := cb.State(); state != StateClosed {
		t.Errorf("After success state = %v, want Closed", state)
	}

	// 3. Failure 1 (Threshold 2)
	dummyErr := errors.New("dummy")
	err = cb.Execute(func() error { return dummyErr })
	if err != dummyErr {
		t.Errorf("Execute(fail) error = %v, want dummyErr", err)
	}
	if state := cb.State(); state != StateClosed {
		t.Errorf("After 1 failure state = %v, want Closed", state)
	}

	// 4. Failure 2 (Threshold reached)
	if err = cb.Execute(func() error { return dummyErr }); err != dummyErr {
		t.Fatal(err)
	}
	if state := cb.State(); state != StateOpen {
		t.Errorf("After 2 failures state = %v, want Open", state)
	}

	// 5. Fail Fast (Open)
	err = cb.Execute(func() error { return nil }) // Should not execute
	if err != ErrCircuitOpen {
		t.Errorf("Execute(Open) error = %v, want ErrCircuitOpen", err)
	}

	// 6. Advance time past timeout -> Half-Open
	mc.Advance(150 * time.Millisecond)
	// First call transitions to Half-Open and executes
	ran := false
	err = cb.Execute(func() error {
		ran = true
		return nil // Success
	})
	if !ran {
		t.Error("Execute(Half-Open) did not run function")
	}
	if err != nil {
		t.Errorf("Execute(Half-Open) error = %v", err)
	}

	// 7. Success in Half-Open -> Closed
	if state := cb.State(); state != StateClosed {
		t.Errorf("After recovery state = %v, want Closed", state)
	}
}

func TestCircuitBreaker_HalfOpenFailure(t *testing.T) {
	// Create mock clock
	mc := newMockClock(time.Now())

	policy := &CircuitBreakerPolicy{
		Enabled:          true,
		FailureThreshold: 1,
		ResetTimeout:     100 * time.Millisecond,
	}
	cb := NewCircuitBreaker(policy)
	cb.clock = mc // Inject mock clock

	// 1. Trip breaker
	_ = cb.Execute(func() error { return errors.New("fail") })
	if cb.State() != StateOpen {
		t.Fatalf("Failed to open breaker")
	}

	// 2. Advance time past timeout
	mc.Advance(150 * time.Millisecond)

	// 3. Fail in Half-Open
	ran := false
	err := cb.Execute(func() error {
		ran = true
		return errors.New("fail again")
	})
	if !ran {
		t.Error("Did not run probe")
	}
	if err == nil {
		t.Error("Expected error")
	}

	// 4. Back to Open
	if state := cb.State(); state != StateOpen {
		t.Errorf("After failed probe state = %v, want Open", state)
	}

	// 5. Fail Fast again
	err = cb.Execute(func() error { return nil })
	if err != ErrCircuitOpen {
		t.Errorf("Expected ErrCircuitOpen, got %v", err)
	}
}

func TestCircuitBreaker_Disabled(t *testing.T) {
	policy := &CircuitBreakerPolicy{Enabled: false}
	cb := NewCircuitBreaker(policy)

	// Should never open
	for i := 0; i < 10; i++ {
		_ = cb.Execute(func() error { return errors.New("fail") })
	}
	if cb.State() != StateClosed {
		t.Errorf("Disabled breaker opened")
	}
}

func TestCircuitBreaker_Concurrency(t *testing.T) {
	policy := &CircuitBreakerPolicy{
		Enabled:          true,
		FailureThreshold: 100,
		ResetTimeout:     100 * time.Millisecond,
	}
	cb := NewCircuitBreaker(policy)

	var wg sync.WaitGroup
	// Run parallel successes and failures
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = cb.Execute(func() error { return nil })
			_ = cb.Execute(func() error { return errors.New("fail") })
		}()
	}
	wg.Wait()
}

func TestCircuitBreaker_EventCallbacks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var open, halfOpen, closed int
		changes := make(chan CircuitState, 3)
		cb := NewCircuitBreaker(&CircuitBreakerPolicy{
			Enabled: true, FailureThreshold: 1, ResetTimeout: time.Second,
			OnStateChange: func(_, to CircuitState) { changes <- to },
			OnOpen:        func() { open++ },
			OnHalfOpen:    func() { halfOpen++ },
			OnClose:       func() { closed++ },
		})
		_ = cb.Execute(func() error { return errors.New("offline") })
		synctest.Wait()
		if open != 1 || len(changes) != 1 || <-changes != StateOpen {
			t.Fatal("missing open callbacks")
		}
		time.Sleep(time.Second)
		_ = cb.Execute(func() error { return nil })
		synctest.Wait()
		if halfOpen != 1 || closed != 1 || len(changes) != 2 {
			t.Fatal("missing recovery callbacks")
		}
	})
}

func TestCircuitBreaker_SuccessThreshold(t *testing.T) {
	mc := newMockClock(time.Now())

	policy := &CircuitBreakerPolicy{
		Enabled:          true,
		FailureThreshold: 1,
		ResetTimeout:     100 * time.Millisecond,
		SuccessThreshold: 3, // Require 3 consecutive successes
	}
	cb := NewCircuitBreaker(policy)
	cb.clock = mc

	// 1. Trip breaker
	_ = cb.Execute(func() error { return errors.New("fail") })
	if cb.State() != StateOpen {
		t.Fatalf("Failed to open breaker")
	}

	// 2. Advance time past timeout
	mc.Advance(150 * time.Millisecond)

	// 3. First success - should stay Half-Open
	_ = cb.Execute(func() error { return nil })
	if cb.State() != StateHalfOpen {
		t.Errorf("After 1 success state = %v, want Half-Open", cb.State())
	}

	// 4. Second success - should stay Half-Open
	_ = cb.Execute(func() error { return nil })
	if cb.State() != StateHalfOpen {
		t.Errorf("After 2 successes state = %v, want Half-Open", cb.State())
	}

	// 5. Third success - NOW should close
	_ = cb.Execute(func() error { return nil })
	if cb.State() != StateClosed {
		t.Errorf("After 3 successes state = %v, want Closed", cb.State())
	}
}

// TestCircuitBreaker_SuccessThreshold_Reset verifies failure resets success count.
func TestCircuitBreaker_SuccessThreshold_Reset(t *testing.T) {
	mc := newMockClock(time.Now())

	policy := &CircuitBreakerPolicy{
		Enabled:          true,
		FailureThreshold: 1,
		ResetTimeout:     100 * time.Millisecond,
		SuccessThreshold: 3,
	}
	cb := NewCircuitBreaker(policy)
	cb.clock = mc

	// Trip breaker
	_ = cb.Execute(func() error { return errors.New("fail") })

	// Advance time past timeout
	mc.Advance(150 * time.Millisecond)

	// Two successes
	_ = cb.Execute(func() error { return nil })
	_ = cb.Execute(func() error { return nil })
	if cb.State() != StateHalfOpen {
		t.Errorf("After 2 successes state = %v, want Half-Open", cb.State())
	}

	// Failure resets counter and goes back to Open
	_ = cb.Execute(func() error { return errors.New("fail") })
	if cb.State() != StateOpen {
		t.Errorf("After failure in half-open state = %v, want Open", cb.State())
	}

	// Advance again, start fresh
	mc.Advance(150 * time.Millisecond)

	// Now need 3 fresh successes
	_ = cb.Execute(func() error { return nil })
	_ = cb.Execute(func() error { return nil })
	_ = cb.Execute(func() error { return nil })
	if cb.State() != StateClosed {
		t.Errorf("After 3 fresh successes state = %v, want Closed", cb.State())
	}
}

// mockClock implements Clock with manual time control (tests only)
type mockClock struct {
	mu      sync.Mutex
	current time.Time
}

// Now returns the mock current time
func (m *mockClock) Now() time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.current
}

// Advance manually advances the mock clock by duration d
func (m *mockClock) Advance(d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.current = m.current.Add(d)
}

// newMockClock creates a new mock clock starting at the given time
func newMockClock(start time.Time) *mockClock {
	return &mockClock{current: start}
}
