package powershell

import (
	"context"
	"fmt"
	"io"
	"testing"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrp/wsman"
	"github.com/smnsjas/go-psrpcore/messages"
	"github.com/smnsjas/go-psrpcore/runspace"
)

func TestWSManHostResponseRouting(t *testing.T) {
	const commandID = "server-command-id"
	const wantReplyStream = "pr"
	poolID, pipelineID := uuid.New(), uuid.New()
	var stream, command string
	client := &mockTransportClient{
		sendFunc: func(_ context.Context, _ *wsman.EndpointReference, id, name string, _ []byte) error {
			stream, command = name, id
			return nil
		},
	}
	transport := NewWSManTransport(client, &wsman.EndpointReference{}, "")
	transport.RegisterPipeline(pipelineID, commandID)
	pool := runspace.New(transport, poolID)
	for _, tc := range []struct {
		msg             *messages.Message
		stream, command string
	}{
		{messages.NewRunspaceHostResponse(poolID, nil), wantReplyStream, ""},
		{messages.NewPipelineHostResponse(poolID, pipelineID, nil), wantReplyStream, commandID},
		{messages.NewPipelineInput(poolID, pipelineID, nil), inputStream, commandID},
	} {
		stream, command = "", ""
		if err := pool.SendMessage(t.Context(), tc.msg); err != nil {
			t.Fatal(err)
		}
		if stream != tc.stream || command != tc.command {
			t.Errorf("%v sent on %q with CommandId %q, want %q and %q", tc.msg.Type, stream, command, tc.stream, tc.command)
		}
	}
}

// TestWSManTransport_Configure verifies Configure updates EPR and CommandID.
func TestWSManTransport_Configure(t *testing.T) {
	mock := &mockWSManClientForPool{}
	transport := NewWSManTransport(mock, nil, "initial-cmd")

	if transport.client != mock {
		t.Error("Client not set")
	}

	newEPR := dummyEPR()
	transport.Configure(mock, newEPR, "new-cmd")

	if transport.epr != newEPR {
		t.Error("EPR not updated")
	}
	if transport.commandID != "new-cmd" {
		t.Errorf("CommandID = %q, want new-cmd", transport.commandID)
	}
}

// TestWSManTransport_Write verifies Write calls Send.
func TestWSManTransport_Write(t *testing.T) {
	// We need a mock that tracks Send calls
	mock := &mockWSManClientForPool{}
	// But mockWSManClientForPool.Send is a stub returning nil.
	// We just want to ensure it compiles and runs without panic for now
	// as we test deeper logic in TestWSManTransport_Write_Success
	transport := NewWSManTransport(mock, nil, "cmd-1")
	if transport == nil {
		t.Error("Transport is nil")
	}
}

type mockTransportClient struct {
	sendFunc    func(ctx context.Context, epr *wsman.EndpointReference, commandID, stream string, data []byte) error
	receiveFunc func(ctx context.Context, epr *wsman.EndpointReference, commandID string) (*wsman.ReceiveResult, error)
	// Embed the basic mock for others
	mockWSManClientForPool
}

func (m *mockTransportClient) Send(ctx context.Context, epr *wsman.EndpointReference, commandID, stream string, data []byte) error {
	if m.sendFunc != nil {
		return m.sendFunc(ctx, epr, commandID, stream, data)
	}
	return m.mockWSManClientForPool.Send(ctx, epr, commandID, stream, data)
}

func (m *mockTransportClient) Receive(ctx context.Context, epr *wsman.EndpointReference, commandID string) (*wsman.ReceiveResult, error) {
	if m.receiveFunc != nil {
		return m.receiveFunc(ctx, epr, commandID)
	}
	return m.mockWSManClientForPool.Receive(ctx, epr, commandID)
}

func TestWSManTransport_Write_Success(t *testing.T) {
	var capturedData []byte
	mock := &mockTransportClient{
		sendFunc: func(ctx context.Context, epr *wsman.EndpointReference, commandID, stream string, data []byte) error {
			capturedData = data
			return nil
		},
	}

	transport := NewWSManTransport(mock, dummyEPR(), "cmd-1")

	data := []byte("some-data")
	n, err := transport.Write(data)
	if err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	if n != len(data) {
		t.Errorf("Written bytes = %d, want %d", n, len(data))
	}
	if string(capturedData) != string(data) {
		t.Errorf("Captured data = %q, want %q", capturedData, data)
	}
}

func TestWSManTransport_Read_Success(t *testing.T) {
	mock := &mockTransportClient{
		receiveFunc: func(ctx context.Context, epr *wsman.EndpointReference, commandID string) (*wsman.ReceiveResult, error) {
			return &wsman.ReceiveResult{
				Stdout: []byte("response"),
			}, nil
		},
	}

	transport := NewWSManTransport(mock, dummyEPR(), "cmd-1")
	buf := make([]byte, 100)
	n, err := transport.Read(buf)
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}
	if n != 8 { // "response"
		t.Errorf("Read n = %d, want 8", n)
	}
	if string(buf[:n]) != "response" {
		t.Errorf("Read data = %q, want response", buf[:n])
	}
}

func TestWSManTransport_Close(t *testing.T) {
	mock := &mockTransportClient{
		// Default mock returns nil for everything relevant (Disconnect, Delete, Signal)
	}
	transport := NewWSManTransport(mock, dummyEPR(), "cmd-1")
	err := transport.Close()
	if err != nil {
		t.Errorf("Close failed: %v", err)
	}
}

func TestWSManTransport_CloseIdleConnections(t *testing.T) {
	mock := &mockTransportClient{}
	transport := NewWSManTransport(mock, dummyEPR(), "cmd-1")
	// Just ensure it doesn't panic
	transport.CloseIdleConnections()
}

func TestPipeline_Methods(t *testing.T) {
	mock := &mockTransportClient{}
	p := &Pipeline{
		client:    mock,
		epr:       dummyEPR(),
		commandID: mockCommandID,
	}

	if p.CommandID() != mockCommandID {
		t.Errorf("CommandID = %q, want %q", p.CommandID(), mockCommandID)
	}

	adapter := p.GetAdapter()
	if adapter == nil {
		t.Fatal("GetAdapter returned nil")
	}
	if adapter.commandID != mockCommandID {
		t.Errorf("Adapter commandID = %q, want %q", adapter.commandID, mockCommandID)
	}

	if err := p.Close(context.Background()); err != nil {
		t.Errorf("Close error = %v", err)
	}
}

// TestWSManTransport_SendPipelineData verifies that SendPipelineData routes
// data with the correct WSMan commandID for registered pipelines.
func TestWSManTransport_SendPipelineData(t *testing.T) {
	pipelineUUID := uuid.New()
	wsmanCmdID := "CMD-" + uuid.New().String()

	tests := []struct {
		name       string
		register   bool
		pipelineID uuid.UUID
		wantCmdID  string
		wantErr    bool
	}{
		{
			name:       "registered pipeline routes correctly",
			register:   true,
			pipelineID: pipelineUUID,
			wantCmdID:  wsmanCmdID,
			wantErr:    false,
		},
		{
			name:       "unregistered pipeline returns error",
			register:   false,
			pipelineID: uuid.New(),
			wantErr:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var capturedCmdID string
			mock := &mockTransportClient{
				sendFunc: func(_ context.Context, _ *wsman.EndpointReference, commandID, stream string, data []byte) error {
					capturedCmdID = commandID
					if stream != "stdin" {
						return fmt.Errorf("unexpected stream: %s", stream)
					}
					return nil
				},
			}

			transport := NewWSManTransport(mock, dummyEPR(), "")

			if tt.register {
				transport.RegisterPipeline(pipelineUUID, wsmanCmdID)
			}

			err := transport.SendPipelineData(tt.pipelineID, []byte("test-data"))

			if tt.wantErr {
				if err == nil {
					t.Error("expected error, got nil")
				}
				return
			}

			if err != nil {
				t.Fatalf("SendPipelineData failed: %v", err)
			}

			if capturedCmdID != tt.wantCmdID {
				t.Errorf("CommandID = %q, want %q", capturedCmdID, tt.wantCmdID)
			}
		})
	}
}

// TestWSManTransport_RegisterUnregister verifies the pipeline ID lifecycle.
func TestWSManTransport_RegisterUnregister(t *testing.T) {
	transport := NewWSManTransport(&mockWSManClientForPool{}, dummyEPR(), "")
	pipelineID := uuid.New()
	cmdID := "CMD-123"

	// Register
	transport.RegisterPipeline(pipelineID, cmdID)

	// Verify registered
	val, ok := transport.pipelineIDs.Load(pipelineID)
	if !ok {
		t.Fatal("pipeline not found after Register")
	}
	if val.(string) != cmdID {
		t.Errorf("commandID = %q, want %q", val, cmdID)
	}

	// Unregister
	transport.UnregisterPipeline(pipelineID)

	// Verify removed
	_, ok = transport.pipelineIDs.Load(pipelineID)
	if ok {
		t.Error("pipeline still present after Unregister")
	}
}

// TestWSManTransport_SendCommand_NoOp verifies SendCommand is a no-op.
func TestWSManTransport_SendCommand_NoOp(t *testing.T) {
	transport := NewWSManTransport(&mockWSManClientForPool{}, dummyEPR(), "")
	if err := transport.SendCommand(uuid.New()); err != nil {
		t.Errorf("SendCommand returned error: %v", err)
	}
}

func TestConfigureStartsFreshReader(t *testing.T) {
	client := &mockTransportClient{receiveFunc: func(_ context.Context, _ *wsman.EndpointReference, id string) (*wsman.ReceiveResult, error) {
		return &wsman.ReceiveResult{Stdout: []byte(id), Done: true}, nil
	}}
	tr := NewWSManTransport(client, dummyEPR(), "old")
	if _, err := io.ReadFull(tr, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"next-command", "last-command"} {
		tr.Configure(client, dummyEPR(), id)
		got, err := io.ReadAll(tr)
		if err != nil || string(got) != id {
			t.Errorf("command %q returned %q, %v", id, got, err)
		}
	}
}
