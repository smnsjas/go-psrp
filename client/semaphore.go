package client

import (
	"context"
	"errors"
	"sync/atomic"
	"time"
)

var (
	// ErrQueueFull is returned when the semaphore queue limit is reached.
	ErrQueueFull = errors.New("client: execution queue is full")

	// ErrAcquireTimeout is returned when waiting for a runspace slot times out.
	ErrAcquireTimeout = errors.New("client: timeout waiting for available runspace")
)

// poolSemaphore bounds active pipelines and the number of callers waiting for a runspace.
type poolSemaphore struct {
	sem      chan struct{}
	queued   atomic.Int32
	maxQueue int
	timeout  time.Duration
}

func newPoolSemaphore(maxRunspaces, maxQueue int, timeout time.Duration) *poolSemaphore {
	if timeout == 0 {
		timeout = time.Minute
	}
	return &poolSemaphore{
		sem:      make(chan struct{}, max(1, maxRunspaces)),
		maxQueue: maxQueue,
		timeout:  timeout,
	}
}

// Acquire reserves a slot. Only callers that have to wait count toward maxQueue.
func (ps *poolSemaphore) Acquire(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case ps.sem <- struct{}{}:
		return nil
	default:
	}

	waiting := ps.queued.Add(1)
	defer ps.queued.Add(-1)
	if ps.maxQueue >= 0 && int(waiting) > ps.maxQueue {
		return ErrQueueFull
	}

	timer := time.NewTimer(ps.timeout)
	defer timer.Stop()
	select {
	case ps.sem <- struct{}{}:
		// Cancellation and a free slot can arrive together.
		if err := ctx.Err(); err != nil {
			ps.Release()
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return ErrAcquireTimeout
	}
}

// Release returns a slot after a successful Acquire.
func (ps *poolSemaphore) Release() {
	select {
	case <-ps.sem:
	default:
	}
}

// Stats reports active pipelines, queued callers and the runspace limit.
func (ps *poolSemaphore) Stats() (active, queued, capacity int) {
	return len(ps.sem), int(ps.queued.Load()), cap(ps.sem)
}
