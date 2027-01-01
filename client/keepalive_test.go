package client

import (
	"bytes"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrpcore/fragments"
	"github.com/smnsjas/go-psrpcore/messages"
	"github.com/smnsjas/go-psrpcore/runspace"
)

func TestClient_Keepalive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var wire bytes.Buffer
		pool := runspace.New(&wire, uuid.New())
		pool.ResumeOpened()
		pool.InitializeAvailabilityIfNeeded()
		c := &Client{config: Config{KeepAliveInterval: time.Second}, psrpPool: pool}
		c.startKeepaliveLocked()
		defer c.stopKeepaliveAndWait()
		time.Sleep(time.Second)
		synctest.Wait()

		f, err := fragments.Decode(wire.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		msg, err := messages.Decode(f.Data)
		if err != nil {
			t.Fatal(err)
		}
		if !f.Start || !f.End || msg.Type != messages.MessageTypeGetAvailableRunspaces ||
			msg.Destination != messages.DestinationServer || msg.RunspaceID != pool.ID() || msg.PipelineID != uuid.Nil {
			t.Fatalf("invalid availability query: %+v", msg)
		}
	})
}
