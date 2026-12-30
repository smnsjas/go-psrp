package client

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrpcore/runspace"
)

func TestCommandCreationQueueObservesDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &Client{connected: true, psrpPool: runspace.New(nil, uuid.New()), backend: &MockBackend{}}
		c.commandGateOnce.Do(func() { c.commandGate = make(chan struct{}, 1) })
		c.commandGate <- struct{}{}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		_, _, _, err := c.startPipeline(ctx, "'must not run'")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("queued command: %v", err)
		}
		if len(c.psrpPool.GetActivePipelineIDs()) != 0 {
			t.Fatal("registered an expired command")
		}
	})
}
