package powershell

import (
	"context"
	"errors"
	"io"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrp/wsman"
	"github.com/smnsjas/go-psrpcore/pipeline"
	"github.com/smnsjas/go-psrpcore/runspace"
)

// mockWSManClientForPool implements PoolClient for tests.
type mockWSManClientForPool struct {
	createEPR    *wsman.EndpointReference
	createErr    error
	deleteErr    error
	deleteCalled bool
	deletedEPR   *wsman.EndpointReference
	connectErr   error
	disconnectFn func(context.Context, *wsman.EndpointReference) error
	signals      int
	idleClosed   bool
}

func (m *mockWSManClientForPool) Create(_ context.Context, _ map[string]string, _ string) (*wsman.EndpointReference, error) {
	return m.createEPR, m.createErr
}

func (m *mockWSManClientForPool) Delete(_ context.Context, epr *wsman.EndpointReference) error {
	m.deleteCalled = true
	m.deletedEPR = epr
	return m.deleteErr
}

func (m *mockWSManClientForPool) Command(
	_ context.Context, _ *wsman.EndpointReference, _, _ string,
) (string, error) {
	return mockCommandID, nil
}

func (m *mockWSManClientForPool) Send(_ context.Context, _ *wsman.EndpointReference, _, _ string, _ []byte) error {
	return nil
}

func (m *mockWSManClientForPool) SendMulti(_ context.Context, _ *wsman.EndpointReference, _, _ string, _ [][]byte) error {
	return nil
}

func (m *mockWSManClientForPool) Receive(_ context.Context, _ *wsman.EndpointReference, _ string) (*wsman.ReceiveResult, error) {
	return &wsman.ReceiveResult{}, nil
}

func (m *mockWSManClientForPool) Signal(_ context.Context, epr *wsman.EndpointReference, command, code string) error {
	if epr == nil || command != mockCommandID || code != wsman.SignalTerminate {
		return errors.New("unexpected signal")
	}
	m.signals++
	return nil
}

func (m *mockWSManClientForPool) Disconnect(ctx context.Context, epr *wsman.EndpointReference) error {
	if m.disconnectFn != nil {
		return m.disconnectFn(ctx, epr)
	}
	return nil
}

func (m *mockWSManClientForPool) Reconnect(_ context.Context, _ string) error {
	return nil
}

func (m *mockWSManClientForPool) Connect(_ context.Context, _ string, _ string) ([]byte, error) {
	return nil, m.connectErr
}

func (m *mockWSManClientForPool) CloseIdleConnections() { m.idleClosed = true }

func TestWSManBackend_ShellID(t *testing.T) {
	mock := &mockWSManClientForPool{}
	transport := NewWSManTransport(mock, nil, "")
	backend := NewWSManBackend(mock, transport)
	epr := dummyEPR()
	epr.Selectors[0].Name = "ShellID"
	backend.SetOpened(true)
	backend.SetEPR(epr)
	if backend.ShellID() != mockShellID {
		t.Fatal("missing shell identifier")
	}
	if _, err := transport.Write([]byte("hello")); err != nil {
		t.Error(err)
	}
	backend.SetEPR(&wsman.EndpointReference{})
	if id := backend.ShellID(); id != "" {
		t.Errorf("new endpoint retained old shell ID %q", id)
	}
	if _, err := transport.Write([]byte("hello")); err == nil {
		t.Error("transport accepted a missing shell ID")
	}
	if err := backend.Close(t.Context()); !errors.Is(err, ErrPoolNotOpened) || mock.deleteCalled {
		t.Errorf("close without a shell: %v, deleted=%t", err, mock.deleteCalled)
	}
}

func TestPoolReceiverPreservesHandshakeBytes(t *testing.T) {
	primary := &mockTransportClient{receiveFunc: func(_ context.Context, _ *wsman.EndpointReference, id string) (*wsman.ReceiveResult, error) {
		if id == mockCommandID {
			return &wsman.ReceiveResult{Stdout: []byte("command")}, nil
		}
		return &wsman.ReceiveResult{Stdout: []byte("open+pending")}, nil
	}}
	receiver := &mockTransportClient{receiveFunc: func(_ context.Context, _ *wsman.EndpointReference, id string) (*wsman.ReceiveResult, error) {
		if id != "" {
			t.Errorf("command %q reached the pool receiver", id)
		}
		return &wsman.ReceiveResult{Stdout: []byte("+event")}, nil
	}}
	epr := dummyEPR()
	tr := NewWSManTransport(primary, epr, "")
	b := NewWSManBackend(primary, tr)
	b.SetPoolReceiver(receiver)
	pool := runspace.New(tr, uuid.New())
	read := func(r io.Reader, want string) {
		t.Helper()
		buf := make([]byte, len(want))
		if _, err := io.ReadFull(r, buf); err != nil || string(buf) != want {
			t.Fatalf("read %q, %v, want %q", buf, err, want)
		}
	}
	read(tr, "open")
	pool.ResumeOpened()
	b.publishShell(pool, epr)
	read(tr, "+pending+event")
	pl, err := pool.CreatePipeline("example")
	if err != nil {
		t.Fatal(err)
	}
	reader, release, err := b.PreparePipeline(t.Context(), pl, "payload")
	if err != nil {
		t.Fatal(err)
	}
	read(reader, "command")
	if err := pool.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Write([]byte("late")); !errors.Is(err, ErrPoolClosed) {
		t.Errorf("write to disconnected shell: %v", err)
	}
	release()
	if err := pool.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := b.Close(t.Context()); err != nil || primary.deleteCalled || primary.signals != 0 {
		t.Fatalf("detached shell cleanup: %v, delete=%t, signals=%d", err, primary.deleteCalled, primary.signals)
	}
}

func TestPoolSendFaultBreaksPool(t *testing.T) {
	client := &mockTransportClient{sendFunc: func(_ context.Context, _ *wsman.EndpointReference, id, stream string, _ []byte) error {
		if id != "" || stream != promptStream {
			t.Error("misrouted pool host response")
		}
		return &wsman.Fault{Code: "Receiver"}
	}}
	epr := dummyEPR()
	tr := NewWSManTransport(client, epr, "")
	b := NewWSManBackend(client, tr)
	pool := runspace.New(tr, uuid.New())
	pool.ResumeOpened()
	b.publishShell(pool, epr)
	pl, err := pool.CreatePipeline("example")
	if err != nil {
		t.Fatal(err)
	}
	pl.OnDone(func() {
		if !b.mu.TryLock() {
			t.Error("pool cleanup ran under the backend lock")
			return
		}
		b.mu.Unlock()
	})
	if err := tr.SendHostResponse(t.Context(), uuid.Nil, [][]byte{{1}}); !wsman.IsFault(err) || pool.State() != runspace.StateBroken {
		t.Fatalf("host reply fault: err=%v state=%s", err, pool.State())
	}
}

// TestWSManBackend_Close verifies close calls Delete.
func TestWSManBackend_Close(t *testing.T) {
	mock := &mockWSManClientForPool{
		createEPR: dummyEPR(),
	}
	transport := NewWSManTransport(mock, nil, "")
	backend := NewWSManBackend(mock, transport)

	// Manually set opened state to test close
	backend.opened = true
	backend.epr = dummyEPR()

	ctx := context.Background()
	err := backend.Close(ctx)
	if err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	if !mock.deleteCalled {
		t.Error("Delete was not called")
	}
	if mock.deletedEPR.Selectors[0].Value != mockShellID {
		t.Errorf("deleted shell ID = %q, want %q", mock.deletedEPR.Selectors[0].Value, mockShellID)
	}
}

// TestWSManBackend_NotOpened verifies Close fails if not opened.
func TestWSManBackend_NotOpened(t *testing.T) {
	mock := &mockWSManClientForPool{}
	transport := NewWSManTransport(mock, nil, "")
	backend := NewWSManBackend(mock, transport)

	ctx := context.Background()

	err := backend.Close(ctx)
	if err != ErrPoolNotOpened {
		t.Errorf("Close on unopened pool: got %v, want ErrPoolNotOpened", err)
	}
}

// TestWSManBackend_Init_CreateError verifies Init handles Create failure.
func TestWSManBackend_Init_CreateError(t *testing.T) {
	expectedErr := errors.New("create failed")
	mock := &mockWSManClientForPool{
		createErr: expectedErr,
	}
	transport := NewWSManTransport(mock, nil, "")
	backend := NewWSManBackend(mock, transport)

	// Create a dummy pool (we need a valid pool to call GetHandshakeFragments)
	// runspace.New requires transport and poolID
	pool := runspace.New(transport, uuid.New())

	ctx := context.Background()
	err := backend.Init(ctx, pool)
	if err == nil {
		t.Error("Init expected error, got nil")
	}
	if err != expectedErr {
		t.Errorf("Init error = %v, want %v", err, expectedErr)
	}
}

// TestWSManBackend_PreparePipeline verifies command creation and cleanup.
func TestWSManBackend_PreparePipeline(t *testing.T) {
	mock := &mockWSManClientForPool{
		createEPR: dummyEPR(),
	}
	transport := NewWSManTransport(mock, nil, "")
	backend := NewWSManBackend(mock, transport)

	// Manually open
	backend.opened = true
	backend.epr = dummyEPR()

	// Dummy pipeline
	pl := pipeline.New(nil, uuid.New(), "echo test")
	ctx := context.Background()

	// Call PreparePipeline
	pTransport, cleanup, err := backend.PreparePipeline(ctx, pl, "payload")
	if err != nil {
		t.Fatalf("PreparePipeline failed: %v", err)
	}
	if pTransport == nil {
		t.Error("Returned transport is nil")
	}
	if cleanup == nil {
		t.Error("Returned cleanup is nil")
	}

	cleanup()
	cleanup()
	if mock.signals != 1 {
		t.Fatalf("cleanup sent %d termination signals, want one", mock.signals)
	}
}

func TestRemoteDisconnectDuringClose(t *testing.T) {
	mock := &mockWSManClientForPool{}
	tr := NewWSManTransport(mock, nil, "")
	b := NewWSManBackend(mock, tr)
	b.SetEPR(dummyEPR())
	b.SetOpened(true)
	pool := runspace.New(tr, uuid.New())
	b.pool = pool
	pool.ResumeOpened()
	events := pool.UserEvents()

	// Hold the transport callback until the subscriber finishes local close.
	b.mu.Lock()
	done := make(chan error, 1)
	go func() { done <- pool.Disconnect() }()
	<-events
	err := pool.Close(t.Context())
	b.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := b.Close(t.Context()); err != nil || mock.deleteCalled {
		t.Fatalf("detached shell deleted=%t, close error=%v", mock.deleteCalled, err)
	}
}

func TestWSManBackend_Disconnect(t *testing.T) {
	mock := &mockWSManClientForPool{
		createEPR: dummyEPR(),
	}
	transport := NewWSManTransport(mock, nil, "")
	backend := NewWSManBackend(mock, transport)

	// Manually open
	backend.opened = true
	backend.epr = dummyEPR()

	ctx := context.Background()
	err := backend.Disconnect(ctx)
	if err != nil {
		t.Fatalf("Disconnect failed: %v", err)
	}

	if !backend.closed {
		t.Error("Backend should be closed after Disconnect")
	}

	// Double disconnect
	err = backend.Disconnect(ctx)
	if err != ErrPoolClosed {
		t.Errorf("Double Disconnect error = %v, want ErrPoolClosed", err)
	}
}

type reconnectClient struct {
	PoolClient
	shellID, resourceURI string
}

func (c *reconnectClient) ReconnectWithResourceURI(_ context.Context, shellID, uri string) error {
	c.shellID, c.resourceURI = shellID, uri
	return nil
}

func TestWSManBackend_Reconnect(t *testing.T) {
	const custom = "http://schemas.microsoft.com/powershell/CustomEndpoint"
	legacy := &mockWSManClientForPool{}
	backend := NewWSManBackend(legacy, nil)
	if err := backend.Reconnect(t.Context(), mockShellID); err != nil {
		t.Fatal(err)
	}
	backend.SetResourceURI(custom)
	if err := backend.Reconnect(t.Context(), mockShellID); err == nil {
		t.Error("custom endpoint silently fell back to the default endpoint")
	}

	client := &reconnectClient{PoolClient: legacy}
	backend = NewWSManBackend(client, nil)
	backend.SetResourceURI(custom)
	if err := backend.Reconnect(t.Context(), mockShellID); err != nil {
		t.Fatal(err)
	}
	if client.shellID != mockShellID || client.resourceURI != custom {
		t.Fatalf("reconnected to %q on %q", client.shellID, client.resourceURI)
	}
}

func TestWSManBackend_Reattach(t *testing.T) {
	disconnectErr := errors.New("disconnect failed")
	disconnects := 0
	mock := &mockWSManClientForPool{
		disconnectFn: func(ctx context.Context, epr *wsman.EndpointReference) error {
			disconnects++
			if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil {
				t.Error("rollback needs an independent, bounded context")
			}
			if epr.ResourceURI != wsman.ResourceURIPowerShell || !slices.Equal(epr.Selectors, dummyEPR().Selectors) {
				t.Errorf("wrong rollback target: %+v", epr)
			}
			return disconnectErr
		},
	}
	transport := NewWSManTransport(mock, nil, "")
	backend := NewWSManBackend(mock, transport)
	pool := runspace.New(transport, uuid.New())
	mock.connectErr = errors.New("connect failed")
	if err := backend.Reattach(t.Context(), pool, mockShellID); !errors.Is(err, mock.connectErr) || disconnects != 0 {
		t.Fatalf("failed Connect: %v, disconnects=%d", err, disconnects)
	}
	if pool.State() != runspace.StateBroken {
		t.Fatalf("failed Connect left pool in %v", pool.State())
	}
	mock.connectErr = nil
	pool = runspace.New(transport, uuid.New())
	err := backend.Reattach(t.Context(), pool, mockShellID)
	if !errors.Is(err, runspace.ErrProtocolViolation) || !errors.Is(err, disconnectErr) || disconnects != 1 {
		t.Fatalf("invalid handshake: %v, disconnects=%d", err, disconnects)
	}
	if mock.deleteCalled || backend.opened || backend.ShellID() != "" || backend.EPR() != nil {
		t.Fatal("deleted or published an unverified shell")
	}
}
