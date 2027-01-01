package client

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func TestPoolSemaphoreCapacity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const slots, waiters = 5, 45
		sem := newPoolSemaphore(slots, waiters, time.Second)
		release := make(chan struct{})
		for range slots + waiters {
			go func() {
				if err := sem.Acquire(t.Context()); err != nil {
					t.Error(err)
					return
				}
				<-release
				sem.Release()
			}()
		}
		synctest.Wait()
		if active, queued, maxSlots := sem.Stats(); active != slots || queued != waiters || maxSlots != slots {
			t.Errorf("pool active=%d queued=%d capacity=%d", active, queued, maxSlots)
		}
		if err := sem.Acquire(t.Context()); err != ErrQueueFull {
			t.Errorf("full queue returned %v", err)
		}
		close(release)
		synctest.Wait()
		if active, queued, _ := sem.Stats(); active != 0 || queued != 0 {
			t.Errorf("pool retained %d active and %d queued", active, queued)
		}
	})
}

func TestPoolSemaphoreAlreadyCanceled(t *testing.T) {
	sem := newPoolSemaphore(1, 0, time.Second)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := sem.Acquire(ctx); err != context.Canceled {
		t.Errorf("free slot returned %v", err)
	}
	if err := sem.Acquire(t.Context()); err != nil {
		t.Fatal("canceled caller occupied a slot")
	}
	defer sem.Release()
	if err := sem.Acquire(ctx); err != context.Canceled {
		t.Errorf("busy slot returned %v", err)
	}
	if err := sem.Acquire(t.Context()); err != ErrQueueFull {
		t.Errorf("zero queue returned %v", err)
	}
}

func TestPoolSemaphoreWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sem := newPoolSemaphore(1, -1, time.Second)
		if err := sem.Acquire(t.Context()); err != nil {
			t.Fatal(err)
		}
		defer sem.Release()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		result := make(chan error, 1)
		go func() { result <- sem.Acquire(ctx) }()
		synctest.Wait()
		cancel()
		if err := <-result; err != context.Canceled {
			t.Errorf("canceled waiter returned %v", err)
		}
		start := time.Now()
		if err := sem.Acquire(t.Context()); err != ErrAcquireTimeout || time.Since(start) != time.Second {
			t.Errorf("wait returned %v after %s", err, time.Since(start))
		}
		if active, queued, _ := sem.Stats(); active != 1 || queued != 0 {
			t.Errorf("pool active=%d queued=%d", active, queued)
		}
	})
}
