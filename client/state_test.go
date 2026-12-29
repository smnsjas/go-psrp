package client

import (
	"context"
	"io"
	"testing"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrpcore/runspace"
)

func TestClient_State(t *testing.T) {
	// 1. Initial State (No Pool)
	c := &Client{}
	if got := c.State(); got != runspace.StateBeforeOpen {
		t.Errorf("State() = %v, want %v", got, runspace.StateBeforeOpen)
	}

	// 2. Mock Pool State
	// We can't easily mock runspace.Pool state directly as fields are private
	// But we can check if it delegates by initializing a real pool
	transport := &struct{ io.ReadWriter }{} // Dummy
	pool := runspace.New(transport, uuid.New())
	c.psrpPool = pool
	if got := c.State(); got != runspace.StateBeforeOpen {
		t.Errorf("State() = %v, want %v", got, runspace.StateBeforeOpen)
	}

	// We can't transition mock pool easily without full handshake simulation
	// covered in integration tests
}

func TestClient_Health(t *testing.T) {
	// 1. Initial State (Unknown)
	c := &Client{}
	if got := c.Health(); got != HealthUnknown {
		t.Errorf("Health() = %v, want %v", got, HealthUnknown)
	}

	// 2. Prepared State (Unknown)
	transport := &spyTransport{writes: make(chan []byte, 10)}
	pool := runspace.New(transport, uuid.New())
	c.psrpPool = pool
	if got := c.Health(); got != HealthUnknown {
		t.Errorf("Health() = %v, want %v", got, HealthUnknown)
	}

	c.connected = true
	pool.ResumeOpened()
	pool.InitializeAvailabilityIfNeeded()
	if got := c.Health(); got != HealthHealthy {
		t.Fatalf("got %v, want healthy", got)
	}
	if err := pool.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := c.Health(); got != HealthUnhealthy {
		t.Fatalf("got %v after Close", got)
	}
}
