package client

import (
	"context"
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

	pool := runspace.New(&noOpTransport{}, uuid.New())
	c.psrpPool = pool
	if got := c.State(); got != runspace.StateBeforeOpen {
		t.Errorf("State() = %v, want %v", got, runspace.StateBeforeOpen)
	}
}

func TestClientObservesBrokenPool(t *testing.T) {
	pool := runspace.New(&noOpTransport{}, uuid.New())
	pool.ResumeOpened()
	c := &Client{connected: true, psrpPool: pool}
	if !c.IsConnected() {
		t.Fatal("open pool reported disconnected")
	}
	pool.Fail(runspace.ErrBroken)
	if c.IsConnected() || c.State() != runspace.StateBroken {
		t.Fatal("client still reported an open pool after dispatch failed")
	}
}

func TestClient_Health(t *testing.T) {
	// 1. Initial State (Unknown)
	c := &Client{}
	if got := c.Health(); got != HealthUnknown {
		t.Errorf("Health() = %v, want %v", got, HealthUnknown)
	}

	// 2. Prepared State (Unknown)
	pool := runspace.New(&noOpTransport{}, uuid.New())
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
