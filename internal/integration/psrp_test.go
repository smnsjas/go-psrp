package integration

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrpcore/fragments"
	"github.com/smnsjas/go-psrpcore/messages"
	"github.com/smnsjas/go-psrpcore/pipeline"
	"github.com/smnsjas/go-psrpcore/runspace"
)

// MockPSRPTransport models a single pool and pipeline with one fragment per
// message. The dispatcher reads responses while the test writes requests.
type MockPSRPTransport struct {
	poolID   uuid.UUID
	objectID uint64
	replies  chan []byte
	pending  []byte
}

func NewMockPSRPTransport(poolID uuid.UUID) *MockPSRPTransport {
	// The longest exchange is Running, one output, and Completed.
	return &MockPSRPTransport{poolID: poolID, replies: make(chan []byte, 3)}
}

func (m *MockPSRPTransport) Write(p []byte) (int, error) {
	frag, err := fragments.Decode(p)
	if err != nil {
		return 0, err
	}
	req, err := messages.Decode(frag.Data)
	if err != nil {
		return 0, err
	}
	if !frag.Start || !frag.End || req.Destination != messages.DestinationServer || req.RunspaceID != m.poolID {
		return 0, errors.New("unexpected request for mock pool")
	}
	var replies []*messages.Message
	switch req.Type {
	case messages.MessageTypeSessionCapability:
		data := []byte(`<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04"><Obj RefId="0"><MS>` +
			`<Version N="protocolversion">2.3</Version>` +
			`<Version N="PSVersion">5.1</Version>` +
			`<Version N="SerializationVersion">1.1.0.1</Version>` +
			`</MS></Obj></Objs>`)
		capability := messages.NewSessionCapability(m.poolID, data)
		capability.Destination = messages.DestinationClient
		replies = []*messages.Message{capability}
	case messages.MessageTypeInitRunspacePool:
		replies = []*messages.Message{messages.NewRunspacePoolStateMessage(m.poolID, messages.RunspacePoolStateOpened, nil)}
	case messages.MessageTypeCreatePipeline:
		replies = []*messages.Message{
			messages.NewPipelineState(m.poolID, req.PipelineID, messages.PipelineStateRunning, nil),
			messages.NewPipelineOutput(m.poolID, req.PipelineID, []byte("<S>Hello</S>")),
			messages.NewPipelineState(m.poolID, req.PipelineID, messages.PipelineStateCompleted, nil),
		}
	default:
		return 0, fmt.Errorf("unexpected message type %v", req.Type)
	}
	for _, reply := range replies {
		if err := m.queueMessage(reply); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func (m *MockPSRPTransport) queueMessage(msg *messages.Message) error {
	data, err := msg.Encode()
	if err != nil {
		return err
	}
	m.objectID++
	frag := fragments.Fragment{ObjectID: m.objectID, Start: true, End: true, Data: data}
	wire, err := frag.Encode()
	if err != nil {
		return err
	}
	select {
	case m.replies <- wire:
		return nil
	default:
		return errors.New("unexpected extra response")
	}
}

func (m *MockPSRPTransport) Read(p []byte) (int, error) {
	return m.ReadContext(context.Background(), p)
}

func (m *MockPSRPTransport) ReadContext(ctx context.Context, p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(m.pending) == 0 {
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case m.pending = <-m.replies:
		}
	}
	n := copy(p, m.pending)
	m.pending = m.pending[n:]
	return n, nil
}

var _ io.ReadWriter = (*MockPSRPTransport)(nil)

// TestPSRPCore_PoolCreation tests creating a Pool with mock transport.
func TestPSRPCore_PoolCreation(t *testing.T) {
	poolID := uuid.New()
	transport := NewMockPSRPTransport(poolID)

	pool := runspace.New(transport, poolID)
	if pool == nil {
		t.Fatal("runspace.New returned nil")
	}

	if pool.State() != runspace.StateBeforeOpen {
		t.Errorf("State = %v, want StateBeforeOpen", pool.State())
	}
}

// TestPSRPCore_PoolOpen tests the full Pool.Open() handshake.
func TestPSRPCore_PoolOpen(t *testing.T) {
	poolID := uuid.New()
	transport := NewMockPSRPTransport(poolID)

	pool := runspace.New(transport, poolID)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	// Open should complete successfully with proper mock responses
	err := pool.Open(ctx)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	defer func() {
		if err := pool.Close(ctx); err != nil {
			t.Error(err)
		}
	}()
	if pool.State() != runspace.StateOpened {
		t.Errorf("State = %v, want StateOpened", pool.State())
	}
}

// TestPSRPCore_PoolOpenClose tests full lifecycle.
func TestPSRPCore_PoolOpenClose(t *testing.T) {
	poolID := uuid.New()
	transport := NewMockPSRPTransport(poolID)

	pool := runspace.New(transport, poolID)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	err := pool.Open(ctx)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	err = pool.Close(ctx)
	if err != nil {
		t.Errorf("Close failed: %v", err)
	}

	if pool.State() != runspace.StateClosed {
		t.Errorf("State = %v, want StateClosed", pool.State())
	}
}

// TestMockPSRPTransport_GeneratesResponses verifies the mock generates correct responses.
func TestMockPSRPTransport_GeneratesResponses(t *testing.T) {
	poolID := uuid.New()
	transport := NewMockPSRPTransport(poolID)

	// Manually create a SESSION_CAPABILITY message
	capMsg := &messages.Message{
		Destination: messages.DestinationServer,
		Type:        messages.MessageTypeSessionCapability,
		RunspaceID:  poolID,
		PipelineID:  uuid.Nil,
		Data:        []byte(`<test/>`),
	}

	// Encode and write it
	msgBytes, err := capMsg.Encode()
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}

	frag := &fragments.Fragment{
		ObjectID:   1,
		FragmentID: 0,
		Start:      true,
		End:        true,
		Data:       msgBytes,
	}

	fragBytes, err := frag.Encode()
	if err != nil {
		t.Fatalf("Fragment.Encode failed: %v", err)
	}
	_, err = transport.Write(fragBytes)
	if err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	// Read the response
	buf := make([]byte, 4096)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	n, err := transport.ReadContext(ctx, buf)
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}

	if n == 0 {
		t.Error("Expected non-empty response")
	}

	// Decode the response fragment
	respFrag, err := fragments.Decode(buf[:n])
	if err != nil {
		t.Fatalf("Decode fragment failed: %v", err)
	}

	// Decode the response message
	respMsg, err := messages.Decode(respFrag.Data)
	if err != nil {
		t.Fatalf("Decode message failed: %v", err)
	}

	// Verify it's a SESSION_CAPABILITY response
	if respMsg.Type != messages.MessageTypeSessionCapability {
		t.Errorf("Response type = %v, want SESSION_CAPABILITY", respMsg.Type)
	}

	if respMsg.Destination != messages.DestinationClient {
		t.Errorf("Response destination = %v, want DestinationClient", respMsg.Destination)
	}
}

// TestPSRPCore_PipelineExecution tests pipeline creation and execution.
func TestPSRPCore_PipelineExecution(t *testing.T) {
	poolID := uuid.New()
	transport := NewMockPSRPTransport(poolID)

	pool := runspace.New(transport, poolID)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	err := pool.Open(ctx)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() {
		if err := pool.Close(ctx); err != nil {
			t.Errorf("close pool: %v", err)
		}
	}()

	// Create a pipeline
	pl, err := pool.CreatePipeline("Write-Output 'Hello'")
	if err != nil {
		t.Fatalf("CreatePipeline failed: %v", err)
	}

	if pl == nil {
		t.Fatal("pipeline is nil")
	}

	if err := pl.Invoke(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-pl.Done():
	}
	if err := pl.Wait(); err != nil {
		t.Fatal(err)
	}
	if pl.State() != pipeline.StateCompleted {
		t.Fatalf("pipeline state = %v", pl.State())
	}
	msg, ok := <-pl.Output()
	if !ok || msg == nil || msg.PipelineID != pl.ID() || !bytes.Equal(msg.Data, []byte("<S>Hello</S>")) {
		t.Fatalf("unexpected output: %v", msg)
	}
	if _, ok := <-pl.Output(); ok {
		t.Fatal("unexpected extra output")
	}
}
