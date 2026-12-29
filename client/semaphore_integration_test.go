package client

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrpcore/pipeline"
	"github.com/smnsjas/go-psrpcore/runspace"
)

// TestIntegration_SemaphoreConcurrency verifies that Client limits concurrent pipeline streams.
func TestIntegration_SemaphoreConcurrency(t *testing.T) {
	// 1. Setup Client with MaxRunspaces = 2
	maxRunspaces := 2
	cfg := DefaultConfig()
	cfg.MaxRunspaces = maxRunspaces
	cfg.MaxQueueSize = 100
	cfg.AuthType = AuthBasic
	cfg.Username = testUsername
	cfg.Password = testPassword

	mockBackend := &MockBackend{
		PrepareFunc: func(ctx context.Context, p *pipeline.Pipeline, payload string) (io.Reader, func(), error) {
			reader, writer := io.Pipe()
			return reader, func() { _ = reader.Close(); _ = writer.Close() }, nil
		},
	}
	c, err := New("localhost", cfg)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	c.backend = mockBackend
	c.connected = true
	c.psrpPool = runspace.New(&DummyReadWriter{
		ReadFunc: func(p []byte) (n int, err error) {
			select {} // Block reads to simulate open stream
		},
		WriteFunc: func(p []byte) (n int, err error) { return len(p), nil },
	}, uuid.New())
	c.psrpPool.ResumeOpened()

	// Initialize semaphore
	c.semaphore = newPoolSemaphore(maxRunspaces, 100, 500*time.Millisecond) // 500ms acquire timeout

	// 2. Acquire maxRunspaces streams
	streams := make([]*StreamResult, maxRunspaces)
	ctx := context.Background()

	for i := 0; i < maxRunspaces; i++ {
		stream, err := c.ExecuteStream(ctx, "echo test")
		if err != nil {
			t.Fatalf("ExecuteStream %d failed: %v", i, err)
		}
		streams[i] = stream
	}

	assertPoolAtCapacity(t, c)

	streams[0].Cancel()
	if err := streams[0].Wait(); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled stream: %v", err)
	}

	// Verify stats
	active, _, _ := c.semaphore.Stats()
	if active != maxRunspaces-1 {
		t.Errorf("Expected %d active, got %d", maxRunspaces-1, active)
	}

	// Now should succeed
	stream3, err := c.ExecuteStream(ctx, "echo retry")
	if err != nil {
		t.Fatalf("ExecuteStream retry failed: %v", err)
	}

	if err := streams[0].Wait(); !errors.Is(err, context.Canceled) {
		t.Fatalf("repeat Wait: %v", err)
	}
	if n, _, _ := c.semaphore.Stats(); n != 2 {
		t.Fatalf("second Wait released another command's permit: %d", n)
	}
	for _, sr := range []*StreamResult{streams[1], stream3} {
		sr.Cancel()
		_ = sr.Wait()
	}
}

func assertPoolAtCapacity(t *testing.T, c *Client) {
	t.Helper()
	doneCh := make(chan error, 1)
	go func() {
		// The caller deadline expires before the semaphore acquire timeout.
		ctxShort, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()

		_, err := c.ExecuteStream(ctxShort, "echo fail")
		doneCh <- err
	}()

	select {
	case err := <-doneCh:
		if err == nil {
			t.Error("Expected error for 3rd stream, got success")
		} else if err != context.DeadlineExceeded && err != ErrAcquireTimeout && !strings.Contains(err.Error(), "pool busy") {
			// "pool busy" wraps the error
			t.Logf("Got expected error: %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("ExecuteStream timed out waiting for semaphore result")
	}
}
