package powershell

import (
	"context"
	"fmt"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrp/hvsock"
	"github.com/smnsjas/go-psrpcore/outofproc"
	"github.com/smnsjas/go-psrpcore/pipeline"
)

func writeHvAck(t *testing.T, server net.Conn, kind outofproc.PacketType, id uuid.UUID) {
	t.Helper()
	if _, err := fmt.Fprintf(server, "<%sAck PSGuid='%s' />", kind, id); err != nil {
		t.Fatal(err)
	}
}

const (
	firstHvPayload  = "one"
	secondHvPayload = "two"
)

func TestHvAckOrderAndClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer func() { _ = server.Close() }()
		a := newHvOutOfProcAdapter(client, hvsock.Options{}, maxHvPendingPackets)
		defer func() { _ = a.Close() }()
		id := uuid.MustParse("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- runHvCommand(ctx, a, id) }()
		peer := outofproc.NewTransportFromReadWriter(server)
		packets := make(chan *outofproc.Packet, 6)
		go func() {
			for {
				p, err := peer.ReceivePacket()
				if err != nil {
					return
				}
				packets <- p
			}
		}()
		for _, want := range []struct {
			kind outofproc.PacketType
			id   uuid.UUID
			data string
		}{
			{outofproc.PacketTypeCommand, id, ""},
			{outofproc.PacketTypeData, id, firstHvPayload},
			{outofproc.PacketTypeData, id, secondHvPayload},
			{outofproc.PacketTypeSignal, id, ""},
			{outofproc.PacketTypeClose, id, ""},
			{outofproc.PacketTypeClose, uuid.Nil, ""},
		} {
			select {
			case pkt := <-packets:
				if pkt.Type != want.kind || pkt.PSGuid != want.id || string(pkt.Data) != want.data {
					t.Fatalf("got %s for %s with %q, want %+v", pkt.Type, pkt.PSGuid, pkt.Data, want)
				}
			case <-ctx.Done():
				t.Fatal("missing", want.kind)
			}
			writeHvAck(t, server, want.kind, uuid.MustParse("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"))
			time.Sleep(50 * time.Millisecond)
			synctest.Wait()
			if len(packets) > 0 || len(done) > 0 {
				t.Fatalf("advanced before matching %sAck", want.kind)
			}
			writeHvAck(t, server, want.kind, want.id)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

func runHvCommand(ctx context.Context, a *hvOutOfProcAdapter, id uuid.UUID) error {
	if err := a.SendCommandContext(ctx, id); err != nil {
		return err
	}
	for _, data := range []string{firstHvPayload, secondHvPayload} {
		if err := a.SendPipelineDataContext(ctx, id, []byte(data)); err != nil {
			return err
		}
	}
	pl := pipeline.NewWithID(nil, uuid.Nil, id)
	pl.Cancel()
	if err := a.finishPipeline(ctx, pl, func() bool { return true }); err != nil {
		return err
	}
	return a.CloseRunspace(ctx, uuid.Nil)
}
