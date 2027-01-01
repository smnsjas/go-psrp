package main

import (
	"testing"

	"github.com/smnsjas/go-psrp/client"
)

func TestValidDemoTarget(t *testing.T) {
	const host, user, vmID = "host", "user", "vm"
	for _, tc := range []struct {
		name, server, user string
		hvSocket           bool
		vmID               string
		concurrent         int
		want               bool
	}{
		{"WinRM", host, user, false, "", 1, true},
		{"PowerShell Direct", "", user, true, vmID, 2, true},
		{"missing server", "", user, false, vmID, 1, false},
		{"missing VM ID", host, user, true, "", 1, false},
		{"missing user", host, "", false, "", 1, false},
		{"zero concurrency", host, user, false, "", 0, false},
		{"negative concurrency", "", user, true, vmID, -1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validDemoTarget(tc.server, tc.user, tc.hvSocket, tc.vmID, tc.concurrent); got != tc.want {
				t.Errorf("validDemoTarget() = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestRunCommandsReportsFailures(t *testing.T) {
	if err := runCommands(t.Context(), new(client.Client), 2); err == nil {
		t.Fatal("commands on a disconnected client reported success")
	}
}
