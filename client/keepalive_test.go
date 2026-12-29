package client

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/smnsjas/go-psrp/powershell"
	"github.com/smnsjas/go-psrpcore/runspace"
)

type spyTransport struct {
	writes chan []byte
}

func (t *spyTransport) Read(p []byte) (n int, err error) {
	// Block forever or return EOF?
	// For keepalive, we just need to keep the connection 'open'.
	// Blocking is safer to simulate an idle connection.
	select {}
}

func (t *spyTransport) Write(p []byte) (n int, err error) {
	// Make a copy
	data := make([]byte, len(p))
	copy(data, p)

	// Send to channel non-blocking
	select {
	case t.writes <- data:
	default:
	}
	return len(p), nil
}

func TestClient_Keepalive(t *testing.T) {
	// Setup spy transport
	transport := &spyTransport{
		writes: make(chan []byte, 10),
	}

	// Setup mock backend
	backend := &MockBackend{
		TransportFunc: func() io.ReadWriter {
			return transport
		},
		InitFunc: func(ctx context.Context, pool *runspace.Pool) error {
			// Init is called in Connect.
			// It returns nil, meaning successful backend init.
			// The pool is already created by client.
			return nil
		},
		SupportsPSRPKeepaliveFunc: func() bool {
			return true
		},
	}

	cfg := Config{
		KeepAliveInterval: 50 * time.Millisecond,
		AuthType:          AuthBasic,
		UseTLS:            true,
		Username:          testUsername,
		Password:          testPassword,
	}

	c, err := New("host", cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	// Inject mock backend via factory
	c.backendFactory = func() (powershell.RunspaceBackend, error) {
		return backend, nil
	}

	c.mu.Lock()
	c.psrpPool = runspace.New(transport, c.poolID)
	c.psrpPool.ResumeOpened()
	// We need to set backend too for startKeepalive check (if any?)
	c.backend = backend
	c.connected = true
	// Start keepalive directly
	c.startKeepaliveLocked()
	c.mu.Unlock()

	// Validate
	select {
	case data := <-transport.writes:
		// We received something!
		if len(data) == 0 {
			t.Error("received empty data, expected keepalive message")
		}
		// PSRP sends fragments, not raw messages.
		// Fragment header is 21 bytes (8+8+1+4).
		// We just verify we received a valid-looking chunk of data.
		if len(data) < 21 {
			t.Errorf("received %d bytes, expected at least 21 bytes for fragment header", len(data))
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Timeout waiting for keepalive message")
	}

	c.stopKeepaliveAndWait()
}
