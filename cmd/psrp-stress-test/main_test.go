package main

import (
	"log/slog"
	"testing"

	"github.com/smnsjas/go-psrp/client"
)

func TestValidTarget(t *testing.T) {
	const host, user, vmID = "host", "user", "vm"
	for _, tc := range []struct {
		name, transport, server, vmID, user string
		want                                bool
	}{
		{"WinRM", transportWSMan, host, "", user, true},
		{"PowerShell Direct", transportHvSocket, "", vmID, user, true},
		{"missing server", transportWSMan, "", vmID, user, false},
		{"missing VM ID", transportHvSocket, host, "", user, false},
		{"missing WinRM user", transportWSMan, host, "", "", false},
		{"missing guest user", transportHvSocket, "", vmID, "", false},
		{"unknown transport", "unknown", host, vmID, user, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validTarget(tc.transport, tc.server, tc.vmID, tc.user); got != tc.want {
				t.Errorf("validTarget() = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestParseLogLevel(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  slog.Level
	}{
		{"", slog.LevelInfo},
		{"DeBuG", slog.LevelDebug},
		{"info", slog.LevelInfo},
		{"WARN", slog.LevelWarn},
		{"error", slog.LevelError},
	} {
		if got, ok := parseLogLevel(tc.input); !ok || got != tc.want {
			t.Errorf("parseLogLevel(%q) = %v, %t, want %v, true", tc.input, got, ok, tc.want)
		}
	}
	if _, ok := parseLogLevel("trace"); ok {
		t.Error("accepted an unsupported log level")
	}
}

func TestRunRequestsReportsFailures(t *testing.T) {
	if status := runRequests(t.Context(), new(client.Client), 3, 0, 1); status != 1 {
		t.Errorf("disconnected client returned status %d, want 1", status)
	}
}
