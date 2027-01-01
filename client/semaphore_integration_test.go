package client

import (
	"context"
	"errors"
	"io"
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
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err := c.ExecuteStream(ctx, "echo fail"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting for a busy pool returned %v, want caller deadline", err)
	}
}
