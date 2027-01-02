package powershell

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrp/hvsock"
	"github.com/smnsjas/go-psrpcore/messages"
	"github.com/smnsjas/go-psrpcore/outofproc"
	"github.com/smnsjas/go-psrpcore/pipeline"
	"github.com/smnsjas/go-psrpcore/runspace"
)

func TestHvBackendSetOptions(t *testing.T) {
	backend := NewHvSocketBackend(uuid.Nil, "", "", "", "", uuid.Nil)
	if err := backend.SetOptions(hvsock.Options{AuthTimeout: -1}); err == nil {
		t.Fatal("backend accepted a negative authentication timeout")
	}
	if err := backend.SetOptions(hvsock.Options{RequireReplyTerminator: true}); err != nil {
		t.Fatal(err)
	}
}

func TestHvAdapterBackpressureWithoutClientDataAck(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() { _ = server.Close() })
	adapter := newHvOutOfProcAdapter(client, hvsock.Options{ReadIdleTimeout: time.Second}, 1)
	t.Cleanup(func() { _ = adapter.Close() })
	peer := outofproc.NewTransportFromReadWriter(server)
	if err := server.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := peer.SendData(outofproc.NullGUID, []byte("first!")); err != nil {
		t.Fatal(err)
	}
	if err := peer.SendData(outofproc.NullGUID, []byte("second")); err != nil {
		t.Fatal(err)
	}

	if err := server.SetReadDeadline(time.Now().Add(25 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if packet, err := peer.ReceivePacket(); err == nil {
		t.Fatalf("unexpected client acknowledgment: %v", packet.Type)
	} else {
		var timeout net.Error
		if !errors.As(err, &timeout) || !timeout.Timeout() {
			t.Fatalf("expected no outbound packet, got %v", err)
		}
	}
	// A third write must wait until the queued first packet is consumed.
	if err := server.SetWriteDeadline(time.Now().Add(25 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if err := peer.SendData(outofproc.NullGUID, []byte("third")); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("full queue did not apply backpressure: %v", err)
	}
	if err := server.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 6)
	if _, err := io.ReadFull(adapter, buf); err != nil || string(buf) != "first!" {
		t.Fatalf("first packet: %q, %v", buf, err)
	}
	if _, err := io.ReadFull(adapter, buf); err != nil || string(buf) != "second" {
		t.Fatalf("second packet: %q, %v", buf, err)
	}
}

func TestHvAdapterCloseInterruptsSocketRead(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = server.Close() }()
	adapter := newHvOutOfProcAdapter(client, hvsock.Options{}, maxHvPendingPackets)
	readDone := make(chan error, 1)
	go func() {
		_, err := adapter.Read(make([]byte, 1))
		readDone <- err
	}()
	closeDone := make(chan error, 1)
	go func() { closeDone <- adapter.Close() }()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("closing the adapter did not interrupt the physical read")
	}
	select {
	case err := <-readDone:
		if err == nil {
			t.Fatal("adapter read appeared to succeed after close")
		}
	case <-time.After(time.Second):
		t.Fatal("adapter read did not stop")
	}
}

func TestHvAdapterReadContextCancelsDuringHandshake(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = server.Close() }()
	adapter := newHvOutOfProcAdapter(client, hvsock.Options{}, maxHvPendingPackets)
	defer func() { _ = adapter.Close() }()
	ctx, cancel := context.WithCancel(t.Context())
	result := make(chan error, 1)
	go func() {
		_, err := adapter.ReadContext(ctx, make([]byte, 1))
		result <- err
	}()
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("handshake read returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("handshake read did not cancel")
	}
}

func TestHvAdapterReadDeadlines(t *testing.T) {
	for _, tc := range []struct {
		name               string
		idle, caller, want time.Duration
		wantErr            error
	}{
		{"default waits for caller", 0, 10 * time.Minute, 10 * time.Minute, context.DeadlineExceeded},
		{"configured idle", time.Minute, 10 * time.Minute, time.Minute, os.ErrDeadlineExceeded},
		{"earlier caller", time.Minute, time.Second, time.Second, context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, server := net.Pipe()
				defer func() { _ = server.Close() }()
				adapter := newHvOutOfProcAdapter(client, hvsock.Options{ReadIdleTimeout: tc.idle}, maxHvPendingPackets)
				defer func() { _ = adapter.Close() }()
				start := time.Now()
				ctx, cancel := context.WithTimeout(t.Context(), tc.caller)
				defer cancel()
				_, err := adapter.ReadContext(ctx, make([]byte, 1))
				if elapsed := time.Since(start); elapsed != tc.want || !errors.Is(err, tc.wantErr) {
					t.Fatalf("read returned %v after %v, want %v after %v", err, elapsed, tc.wantErr, tc.want)
				}
			})
		})
	}
}

func TestHvAdapterWriteDeadlines(t *testing.T) {
	for _, tc := range []struct {
		name                string
		write, caller, want time.Duration
		queued              bool
	}{
		{"default", 0, time.Minute, 30 * time.Second, false},
		{"extended", time.Minute, 10 * time.Minute, time.Minute, false},
		{"queued", 2 * time.Second, time.Minute, 2 * time.Second, true},
		{"caller during write", time.Minute, time.Second, time.Second, false},
		{"caller while queued", time.Minute, time.Second, time.Second, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, server := net.Pipe()
				defer func() { _ = server.Close() }()
				adapter := newHvOutOfProcAdapter(client, hvsock.Options{WriteTimeout: tc.write}, maxHvPendingPackets)
				defer func() { _ = adapter.Close() }()
				if tc.queued {
					adapter.writeSlot <- struct{}{}
				}
				start := time.Now()
				ctx, cancel := context.WithTimeout(t.Context(), tc.caller)
				defer cancel()
				err := adapter.SendCommandContext(ctx, uuid.New())
				if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("expected a write timeout, got %v", err)
				}
				if elapsed := time.Since(start); elapsed != tc.want {
					t.Fatalf("write waited %v, want %v", elapsed, tc.want)
				}
			})
		})
	}
}

func TestHvPacketFramingAtEverySplit(t *testing.T) {
	const guid = "00000000-0000-0000-0000-000000000000"
	const data = "<Data Stream='Default' PSGuid='" + guid + "'>YWJj</Data>"
	const ack = "<DataAck PSGuid='" + guid + "' />"
	const input = data + ack + "\r\n" + data
	const want = data + "\n" + ack + "\n" + data + "\n"
	for i := 1; i < len(input); i++ {
		frame := &hvPacketReader{r: io.MultiReader(strings.NewReader(input[:i]), strings.NewReader(input[i:]))}
		got, err := io.ReadAll(frame)
		if err != nil || string(got) != want {
			t.Errorf("split at byte %d after %q: got %q, %v", i, input[i-1], got, err)
		}
	}
}

func TestHvFramingByteAtATime(t *testing.T) {
	var wire bytes.Buffer
	peer := outofproc.NewTransportFromReadWriter(&wire)
	payload := bytes.Repeat([]byte("abcd"), 128)
	if err := peer.SendData(outofproc.NullGUID, payload); err != nil {
		t.Fatal(err)
	}
	frame := &hvPacketReader{r: iotest.OneByteReader(&wire)}
	got, err := outofproc.NewTransport(frame, io.Discard).ReceivePacket()
	if err != nil {
		t.Fatal(err)
	}
	if got.Type != outofproc.PacketTypeData || !bytes.Equal(got.Data, payload) {
		t.Error("fragmented packet changed during reassembly")
	}
}

func TestHvFramingRemoteErrorAcrossReads(t *testing.T) {
	const marker = "__HyperVSocketError__"
	for i := 1; i < len(marker); i++ {
		frame := &hvPacketReader{r: io.MultiReader(strings.NewReader("<Data>"+strings.Repeat("A", 64)+marker[:i]), strings.NewReader(marker[i:]+"private diagnostic"))}
		got, err := io.ReadAll(frame)
		if err == nil || errors.Is(err, io.ErrUnexpectedEOF) || strings.Contains(err.Error(), "private diagnostic") || len(got) != 0 {
			t.Fatalf("remote error split at %d was missed or exposed", i)
		}
	}
}

func TestHvPacketFramingBoundsIncompleteData(t *testing.T) {
	framing := &hvPacketReader{r: strings.NewReader("<Data>" + strings.Repeat("a", maxHvPacketBytes))}
	if _, err := framing.Read(make([]byte, 10)); err == nil {
		t.Fatal("oversized partial frame was accepted")
	}
	framing = &hvPacketReader{r: strings.NewReader("<Data>abc")}
	if _, err := io.ReadAll(framing); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("unfinished packet returned %v", err)
	}
	framing = &hvPacketReader{r: io.MultiReader(
		strings.NewReader("<Da"), strings.NewReader("ta>abc</Data><CommandAck />"),
	)}
	data, err := io.ReadAll(framing)
	if err != nil || !bytes.Equal(data, []byte("<Data>abc</Data>\n<CommandAck />\n")) {
		t.Fatalf("unexpected framing output %q, %v", data, err)
	}
}

func TestHvStopTargetsAbortedCommandAndWaitsForItsAcknowledgment(t *testing.T) {
	adapter, peer, _ := newHvStopFixture(t)
	pl := pipeline.NewWithID(nil, uuid.New(), uuid.New())
	pl.Cancel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	result := make(chan error, 1)
	go func() { result <- adapter.stopFailedPipeline(ctx, pl, func() bool { return true }) }()
	packet, err := peer.ReceivePacket()
	if err != nil || packet.Type != outofproc.PacketTypeSignal || packet.PSGuid != pl.ID() {
		t.Fatalf("signal packet = %v, error = %v", packet, err)
	}
	if err := peer.SendSignalAck(uuid.New()); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		t.Fatalf("cleanup accepted an acknowledgment for a different pipeline: %v", err)
	default:
	}
	if err := peer.SendSignalAck(pl.ID()); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatalf("cleanup after SignalAck: %v", err)
	}
}

func openHvTestCommand(t *testing.T, adapter *hvOutOfProcAdapter, peer *outofproc.Transport, socket net.Conn, id uuid.UUID) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- adapter.SendCommandContext(t.Context(), id) }()
	packet, err := peer.ReceivePacket()
	if err != nil || packet.Type != outofproc.PacketTypeCommand || packet.PSGuid != id {
		t.Fatalf("expected command, got %v, %v", packet, err)
	}
	if _, err := io.WriteString(socket, `<CommandAck PSGuid="`+id.String()+`" />`); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestHvProtocolStopIsNotRepeated(t *testing.T) {
	adapter, peer, socket := newHvStopFixture(t)
	pool := runspace.New(adapter, uuid.New())
	pool.ResumeOpened()
	pl := pipeline.NewWithID(pool, pool.ID(), uuid.New())
	if err := pool.AdoptPipeline(pl); err != nil {
		t.Fatal(err)
	}
	openHvTestCommand(t, adapter, peer, socket, pl.ID())
	// Core stops the pipeline when it cannot decode the peer's terminal state.
	msg := &messages.Message{Type: messages.MessageTypePipelineState, Data: []byte("<bad")}
	if err := pl.HandleMessage(msg); err != nil {
		t.Fatal(err)
	}
	signal, err := peer.ReceivePacket()
	if err != nil || signal.Type != outofproc.PacketTypeSignal || signal.PSGuid != pl.ID() {
		t.Fatalf("expected one protocol stop, got %v, %v", signal, err)
	}
	if err := peer.SendSignalAck(pl.ID()); err != nil {
		t.Fatal(err)
	}
	if err := pl.Wait(); err == nil || pl.State() != pipeline.StateFailed {
		t.Fatalf("invalid terminal state did not fail the pipeline: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- adapter.finishPipeline(t.Context(), pl, func() bool { return true }) }()
	packet, err := peer.ReceivePacket()
	if err != nil || packet.Type != outofproc.PacketTypeClose || packet.PSGuid != pl.ID() {
		t.Fatalf("expected release after stop, got %v, %v", packet, err)
	}
	if err := peer.SendCloseAck(pl.ID()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	openHvTestCommand(t, adapter, peer, socket, uuid.New())
}

func TestHvStopSkipsTerminalOrInactiveCommands(t *testing.T) {
	for _, tc := range []struct {
		name, state    string
		active, closed bool
	}{
		{name: "completed", state: "4", active: true},
		{name: "stopped", state: "3", active: true},
		{name: "server failed", state: "5", active: true},
		{name: "detached"},
		{name: "closed connection", active: true, closed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			adapter, peer, socket := newHvStopFixture(t)
			pl := pipeline.NewWithID(nil, uuid.New(), uuid.New())
			if tc.state != "" {
				msg := &messages.Message{Type: messages.MessageTypePipelineState, Data: []byte("<I32>" + tc.state + "</I32>")}
				if err := pl.HandleMessage(msg); err != nil {
					t.Fatal(err)
				}
			} else {
				pl.Fail(errors.New("locally aborted command"))
			}
			if tc.closed {
				if err := adapter.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if err := adapter.stopFailedPipeline(t.Context(), pl, func() bool { return tc.active }); err != nil {
				t.Fatal(err)
			}
			_ = socket.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
			if packet, err := peer.ReceivePacket(); err == nil {
				t.Fatalf("unexpected packet for inactive command: %s", packet.Type)
			}
		})
	}
}

func TestHvStopRechecksAttachmentAfterWriteQueue(t *testing.T) {
	adapter, peer, socket := newHvStopFixture(t)
	pl := pipeline.NewWithID(nil, uuid.New(), uuid.New())
	pl.Cancel()
	var attached atomic.Bool
	attached.Store(true)
	started := make(chan struct{}, 1)
	active := func() bool {
		value := attached.Load()
		select {
		case started <- struct{}{}:
		default:
		}
		return value
	}
	adapter.writeSlot <- struct{}{}
	result := make(chan error, 1)
	go func() { result <- adapter.stopFailedPipeline(t.Context(), pl, active) }()
	<-started
	attached.Store(false)
	<-adapter.writeSlot
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	_ = socket.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
	if packet, err := peer.ReceivePacket(); err == nil {
		t.Fatalf("stop queued before detach wrote a %s packet after detach", packet.Type)
	}
}

func TestHvStopDeadlineBoundsBothQueuedAndBlockedWrites(t *testing.T) {
	for _, queue := range []bool{false, true} {
		adapter, _, _ := newHvStopFixture(t)
		if queue {
			adapter.writeSlot <- struct{}{}
		}
		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
		result := make(chan error, 1)
		go func() { result <- adapter.signalAndWait(ctx, uuid.New(), func() bool { return true }) }()
		select {
		case err := <-result:
			if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("queued=%t bounded write returned %v", queue, err)
			}
		case <-time.After(time.Second):
			t.Fatalf("queued=%t signal write exceeded its deadline", queue)
		}
		cancel()
		if queue {
			<-adapter.writeSlot
		}
	}
}

func TestHvStopDeadlineBoundsWaitForAcknowledgment(t *testing.T) {
	adapter, peer, _ := newHvStopFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- adapter.signalAndWait(ctx, uuid.New(), func() bool { return true }) }()
	packet, err := peer.ReceivePacket()
	if err != nil || packet.Type != outofproc.PacketTypeSignal {
		t.Fatalf("signal packet = %v, error = %v", packet, err)
	}
	select {
	case err := <-result:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("missing acknowledgment returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("missing acknowledgment stranded cleanup")
	}
}

func TestHvPacketTraceExcludesPayload(t *testing.T) {
	const canary = "fixture-script-canary"
	encoded := base64.StdEncoding.EncodeToString([]byte(canary))
	var logs bytes.Buffer
	originalTrace, originalOutput := hvTrace, log.Writer()
	hvTrace = true
	log.SetOutput(&logs)
	t.Cleanup(func() {
		hvTrace = originalTrace
		log.SetOutput(originalOutput)
	})
	frame := &hvPacketReader{r: strings.NewReader("<Data>" + encoded + "</Data>")}
	if _, err := io.ReadAll(frame); err != nil {
		t.Fatal(err)
	}
	if result := logs.String(); !strings.Contains(result, "packet data=true bytes=") ||
		strings.Contains(result, canary) || strings.Contains(result, encoded) {
		t.Fatal("HvSocket trace did not contain only packet metadata")
	}
}

func newHvStopFixture(t *testing.T) (*hvOutOfProcAdapter, *outofproc.Transport, net.Conn) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { _ = server.Close() })
	if err := server.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	adapter := newHvOutOfProcAdapter(client, hvsock.Options{}, maxHvPendingPackets)
	t.Cleanup(func() { _ = adapter.Close() })
	return adapter, outofproc.NewTransportFromReadWriter(server), server
}
