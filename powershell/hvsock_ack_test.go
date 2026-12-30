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
		go func() {
			err := a.SendCommandContext(ctx, id)
			if err == nil {
				err = a.SendPipelineDataContext(ctx, id, []byte("one"))
			}
			if err == nil {
				err = a.SendPipelineDataContext(ctx, id, []byte("two"))
			}
			if err == nil {
				pl := pipeline.NewWithID(nil, uuid.Nil, id)
				pl.Cancel()
				err = a.finishPipeline(ctx, pl, func() bool { return true })
			}
			if err == nil {
				err = a.CloseRunspace(ctx, uuid.Nil)
			}
			done <- err
		}()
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
		}{
			{outofproc.PacketTypeCommand, id}, {outofproc.PacketTypeData, id}, {outofproc.PacketTypeData, id},
			{outofproc.PacketTypeSignal, id}, {outofproc.PacketTypeClose, id}, {outofproc.PacketTypeClose, uuid.Nil},
		} {
			select {
			case pkt := <-packets:
				if pkt.Type != want.kind || pkt.PSGuid != want.id {
					t.Fatalf("unexpected %s for %s", pkt.Type, pkt.PSGuid)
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
