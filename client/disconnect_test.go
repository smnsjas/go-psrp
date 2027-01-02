package client

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrp/wsman"
)

func TestDisconnectPreservesRunningCommand(t *testing.T) {
	f := &streamWSManFixture{t: t, poolID: uuid.New(), started: make(chan struct{})}
	c := fixtureWSMan(t, func(ctx context.Context, body string) (string, error) {
		switch {
		case strings.Contains(body, wsman.ActionDisconnect):
			return wsmanDisconnectReply, nil
		case strings.Contains(body, wsman.ActionReceive) && strings.Contains(body, wsmanCommandIDAttribute):
			// A pending Receive can reply with a fault after Disconnect.
			// Neither that fault nor local cleanup may signal the command.
			close(f.started)
			<-ctx.Done()
			return soapFaultReply, nil
		}
		return f.handle(ctx, body)
	})
	attachStreamFixture(t, c, f.poolID, uuid.New())
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	sr, err := c.ExecuteStreamWithInput(ctx, "example")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-f.started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := c.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	if err := sr.Wait(); err == nil {
		t.Error("local pipeline completed successfully despite interruption")
	}
	if _, err := c.ExecuteStream(ctx, "example"); !errors.Is(err, ErrNotConnected) {
		t.Errorf("start while disconnected: %v", err)
	}
	if f.signals.Load() != 0 || f.commands.Load() != 1 {
		t.Fatalf("signals=%d commands=%d", f.signals.Load(), f.commands.Load())
	}
}
