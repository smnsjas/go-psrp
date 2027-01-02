package powershell

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrp/wsman"
)

const (
	inputStream  = "stdin"
	promptStream = "pr"
	stopSignal   = "powershell/signal/crtl_c"
)

// WSManTransport bridges a WSMan command to go-psrpcore's io.ReadWriter.
type WSManTransport struct {
	mu      sync.Mutex
	writeMu sync.Mutex // Serializes writes to ensure fragment order

	client    PoolClient
	epr       *wsman.EndpointReference
	commandID string
	ctx       context.Context

	reader *commandReader

	// Server command IDs belong to the current endpoint. Guard both with mu.
	pipelineIDs map[uuid.UUID]string
}

// NewWSManTransport creates a transport that bridges WSMan to io.ReadWriter.
// The client, epr, and commandID can be set later via Configure if needed.
func NewWSManTransport(client PoolClient, epr *wsman.EndpointReference, commandID string) *WSManTransport {
	return &WSManTransport{
		client:    client,
		epr:       epr,
		commandID: commandID,
		ctx:       context.Background(),
		reader:    new(commandReader),
	}
}

// SetContext sets the context for operations.
func (t *WSManTransport) SetContext(ctx context.Context) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ctx = ctx
}

func (t *WSManTransport) snapshot() (PoolClient, *wsman.EndpointReference, string, context.Context) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.client, t.epr, t.commandID, t.ctx
}

// CommandID is the opaque server identifier for this command.
func (t *WSManTransport) CommandID() string {
	_, _, id, _ := t.snapshot()
	return id
}

func (t *WSManTransport) Write(p []byte) (int, error) {
	_, _, _, ctx := t.snapshot()
	return t.WriteContext(ctx, p)
}

// WriteContext sends a session-level message with the caller's deadline.
func (t *WSManTransport) WriteContext(ctx context.Context, p []byte) (int, error) {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	client, epr, id, _ := t.snapshot()
	if client == nil || epr == nil {
		return 0, fmt.Errorf("transport not configured")
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := client.Send(ctx, epr, id, inputStream, p); err != nil {
		return 0, fmt.Errorf("wsman send: %w", signalCommandFault(ctx, client, epr, id, err))
	}
	return len(p), nil
}

// Read receives data from the command's stdout via WSMan Receive.
// Returns io.EOF when the command completes.
// This method blocks until data is available or the context is canceled.
func (t *WSManTransport) Read(p []byte) (int, error) {
	_, _, _, ctx := t.snapshot()
	return t.ReadContext(ctx, p)
}

// ReadContext serializes the read buffer independently of writes and setup.
func (t *WSManTransport) ReadContext(ctx context.Context, p []byte) (int, error) {
	t.mu.Lock()
	reader, client, epr, id := t.reader, t.client, t.epr, t.commandID
	t.mu.Unlock()
	n, err := reader.read(ctx, p, client, epr, id)
	if err != nil {
		return n, signalCommandFault(ctx, client, epr, id, err)
	}
	return n, nil
}

// Close records a pool detach or signals a command to terminate.
func (t *WSManTransport) Close() error {
	client, epr, id, ctx := t.snapshot()
	if client == nil || epr == nil {
		return nil
	}
	if id == "" {
		if shell, ok := client.(*shellClient); ok {
			shell.closePool(epr)
		}
		return nil
	}
	return client.Signal(ctx, epr, id, SignalTerminate)
}

// setClient preserves unread bytes from the last handshake response.
func (t *WSManTransport) setClient(client PoolClient) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.client = client
}

// Configure sets the WSMan client and IDs for the transport.
// In-flight reads finish on the previous command. Subsequent reads start
// with an empty buffer and independent completion state. Register pipeline
// routes after Configure, since command IDs belong to a single shell.
func (t *WSManTransport) Configure(client PoolClient, epr *wsman.EndpointReference, commandID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.client = client
	t.epr = epr
	t.commandID = commandID
	t.reader = new(commandReader)
	t.pipelineIDs = nil
}

// CloseIdleConnections closes any idle connections in the underlying WSMan client.
// This forces a fresh NTLM handshake for subsequent requests.
func (t *WSManTransport) CloseIdleConnections() {
	if client, _, _, _ := t.snapshot(); client != nil {
		client.CloseIdleConnections()
	}
}

// RegisterPipeline records the mapping from a PSRP pipeline UUID to its
// WSMan command ID. This must be called after wsman.Client.Command()
// returns, so that SendPipelineData can route data with the correct CommandId.
func (t *WSManTransport) RegisterPipeline(pipelineID uuid.UUID, commandID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.pipelineIDs == nil {
		t.pipelineIDs = make(map[uuid.UUID]string)
	}
	t.pipelineIDs[pipelineID] = commandID
}

// UnregisterPipeline removes the pipeline-to-commandID mapping.
// Call this during pipeline cleanup (before or after Signal/terminate).
func (t *WSManTransport) UnregisterPipeline(pipelineID uuid.UUID) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.pipelineIDs, pipelineID)
}

// SendCommand is a no-op for WSMan transports.
// WSMan command creation is handled separately by PreparePipeline via
// wsman.Client.Command(), so no additional action is needed here.
func (t *WSManTransport) SendCommand(_ uuid.UUID) error {
	return nil
}

func (t *WSManTransport) SendPipelineData(id uuid.UUID, data []byte) error {
	_, _, _, ctx := t.snapshot()
	return t.SendPipelineDataContext(ctx, id, data)
}

func (t *WSManTransport) SendPipelineDataBatch(id uuid.UUID, data [][]byte) error {
	_, _, _, ctx := t.snapshot()
	return t.SendPipelineDataBatchContext(ctx, id, data)
}

// SendPipelineDataContext implements the core multiplexed transport.
func (t *WSManTransport) SendPipelineDataContext(ctx context.Context, id uuid.UUID, data []byte) error {
	return t.send(ctx, id, inputStream, [][]byte{data})
}

// SendPipelineDataBatchContext preserves fragment order within the batch.
func (t *WSManTransport) SendPipelineDataBatchContext(ctx context.Context, id uuid.UUID, data [][]byte) error {
	return t.send(ctx, id, inputStream, data)
}

// SendHostResponse uses the prompt response stream for every fragment of a
// host reply. Pool replies omit CommandId (MS-PSRP 3.1.5.3.5).
func (t *WSManTransport) SendHostResponse(ctx context.Context, id uuid.UUID, data [][]byte) error {
	return t.send(ctx, id, promptStream, data)
}

func (t *WSManTransport) send(ctx context.Context, id uuid.UUID, stream string, data [][]byte) error {
	if len(data) == 0 {
		return nil
	}
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	client, epr, cmd, err := t.target(id, stream == promptStream)
	if err != nil {
		return err
	}
	if len(data) == 1 {
		err = client.Send(ctx, epr, cmd, stream, data[0])
	} else {
		err = client.SendMulti(ctx, epr, cmd, stream, data)
	}
	if err != nil {
		// Core already stops the pipeline when a host callback fails.
		if stream != promptStream {
			err = signalCommandFault(ctx, client, epr, cmd, err)
		}
		return fmt.Errorf("wsman send %s: %w", stream, err)
	}
	return nil
}

// A command fault requires a PowerShell stop before the caller releases the
// command (MS-PSRP 3.1.5.3.13). Empty polls and local errors are not faults.
func signalCommandFault(ctx context.Context, client PoolClient, epr *wsman.EndpointReference, id string, err error) error {
	if id == "" || !wsman.IsFault(err) {
		return err
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return errors.Join(err, client.Signal(cleanup, epr, id, stopSignal))
}

// SignalPipeline stops a running pipeline. Terminate is a separate cleanup
// operation. The spelling "crtl" is intentional (MS-PSRP 3.1.5.3.9).
func (t *WSManTransport) SignalPipeline(ctx context.Context, id uuid.UUID) error {
	client, epr, cmd, err := t.target(id, false)
	if err != nil {
		return err
	}
	return client.Signal(ctx, epr, cmd, stopSignal)
}

func (t *WSManTransport) target(id uuid.UUID, allowPool bool) (PoolClient, *wsman.EndpointReference, string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.client == nil || t.epr == nil {
		return nil, nil, "", fmt.Errorf("transport not configured")
	}
	if id == uuid.Nil && allowPool {
		return t.client, t.epr, "", nil
	}
	cmd, ok := t.pipelineIDs[id]
	if !ok {
		return nil, nil, "", fmt.Errorf("unknown pipeline %s: not registered", id)
	}
	if cmd == "" {
		return nil, nil, "", fmt.Errorf("invalid command ID for pipeline %s", id)
	}
	return t.client, t.epr, cmd, nil
}
