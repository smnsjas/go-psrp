package main

import (
	"testing"
	"time"

	"github.com/smnsjas/go-psrp/client"
)

func TestGetPasswordPrecedence(t *testing.T) {
	t.Setenv("PSRP_PASSWORD", "environment")
	if got, err := getPassword("flag"); err != nil || got != "flag" {
		t.Fatal("explicit value should take precedence over the environment")
	}
	if got, err := getPassword(""); err != nil || got != "environment" {
		t.Fatal("missing flag should use the environment")
	}
}

func TestReconnectCycleFailsOnInitialCommandError(t *testing.T) {
	if status := runReconnectCycle(t.Context(), new(client.Client), time.Second); status != 1 {
		t.Errorf("disconnected client returned status %d, want 1", status)
	}
}
