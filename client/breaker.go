package client

import (
	"cmp"
	"errors"
	"sync"
	"time"
)

// CircuitState represents the state of the circuit breaker.
type CircuitState int

const (
	// StateClosed means the circuit acts normally (requests pass).
	StateClosed CircuitState = iota
	// StateOpen means the circuit fails fast (requests blocked).
	StateOpen
	// StateHalfOpen means the circuit is probing (one request passes).
	StateHalfOpen
)

// String returns the string representation of the state.
func (s CircuitState) String() string {
	switch s {
	case StateClosed:
		return "Closed"
	case StateOpen:
		return "Open"
	case StateHalfOpen:
		return "Half-Open"
	default:
		return "Unknown"
	}
}

// ErrCircuitOpen is returned when the circuit breaker is open.
var ErrCircuitOpen = errors.New("circuit breaker is open")

// CircuitBreaker implements the Circuit Breaker pattern.
type CircuitBreaker struct {
	mu sync.Mutex

	state       CircuitState
	generation  uint64 // Ignore work admitted before the last state change.
	probing     bool
	failures    int
	successes   int // Consecutive successes in half-open state
	lastFailure time.Time

	// Policy
	threshold        int
	successThreshold int
	timeout          time.Duration
	enabled          bool
	clock            Clock

	// Event callbacks
	onStateChange func(from, to CircuitState)
	onOpen        func()
	onClose       func()
	onHalfOpen    func()
}

// NewCircuitBreaker creates a new circuit breaker with the given policy.
func NewCircuitBreaker(policy *CircuitBreakerPolicy) *CircuitBreaker {
	if policy == nil {
		return &CircuitBreaker{enabled: false, clock: realClock{}}
	}
	defaults := DefaultCircuitBreakerPolicy()
	return &CircuitBreaker{
		state:            StateClosed,
		threshold:        cmp.Or(policy.FailureThreshold, defaults.FailureThreshold),
		successThreshold: max(1, policy.SuccessThreshold),
		timeout:          cmp.Or(policy.ResetTimeout, defaults.ResetTimeout),
		enabled:          policy.Enabled,
		clock:            realClock{},
		onStateChange:    policy.OnStateChange,
		onOpen:           policy.OnOpen,
		onClose:          policy.OnClose,
		onHalfOpen:       policy.OnHalfOpen,
	}
}

// Execute runs the given function within the circuit breaker context.
func (cb *CircuitBreaker) Execute(fn func() error) error {
	if !cb.enabled {
		return fn()
	}

	generation, ok := cb.admit()
	if !ok {
		return ErrCircuitOpen
	}
	// Release the probe even if the caller panics.
	err := ErrCircuitOpen
	defer func() { cb.updateState(generation, err) }()
	err = fn()
	return err
}

func (cb *CircuitBreaker) admit() (uint64, bool) {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	if cb.state == StateOpen {
		if cb.clock.Now().Sub(cb.lastFailure) < cb.timeout {
			return 0, false
		}
		cb.transitionToLocked(StateHalfOpen)
	}
	if cb.probing {
		return 0, false
	}
	cb.probing = cb.state == StateHalfOpen
	return cb.generation, true
}

// transitionToLocked changes state and fires callbacks.
// Must be called with cb.mu held.
func (cb *CircuitBreaker) transitionToLocked(newState CircuitState) {
	if cb.state == newState {
		return
	}
	oldState := cb.state
	cb.state = newState
	cb.generation++

	// Reset counters on state change
	if newState == StateHalfOpen {
		cb.successes = 0 // Reset success counter when entering half-open
	}

	// Fire callbacks asynchronously to prevent blocking
	if cb.onStateChange != nil {
		go cb.onStateChange(oldState, newState)
	}

	switch newState {
	case StateOpen:
		if cb.onOpen != nil {
			go cb.onOpen()
		}
	case StateClosed:
		if cb.onClose != nil {
			go cb.onClose()
		}
	case StateHalfOpen:
		if cb.onHalfOpen != nil {
			go cb.onHalfOpen()
		}
	}
}

func (cb *CircuitBreaker) updateState(generation uint64, err error) {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	if generation != cb.generation {
		return
	}
	cb.probing = false
	if err == ErrCircuitOpen {
		return
	}
	if err == nil {
		cb.failures = 0
		if cb.state == StateHalfOpen {
			cb.successes++
			if cb.successes >= cb.successThreshold {
				cb.transitionToLocked(StateClosed)
			}
		}
		return
	}

	cb.failures++
	if cb.state == StateHalfOpen || cb.failures >= cb.threshold {
		cb.lastFailure = cb.clock.Now()
		cb.transitionToLocked(StateOpen)
	}
}

// State returns the current state (thread-safe).
func (cb *CircuitBreaker) State() CircuitState {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	return cb.state
}
