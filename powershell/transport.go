package powershell

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"sync"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrp/wsman"
)

const (
	inputStream  = "stdin"
	promptStream = "pr"
)

// WSManTransport bridges a WSMan command to go-psrpcore's io.ReadWriter.
type WSManTransport struct {
	mu      sync.Mutex
	readMu  sync.Mutex
	writeMu sync.Mutex // Serializes writes to ensure fragment order

	client    PoolClient
	epr       *wsman.EndpointReference
	commandID string
	ctx       context.Context

	// Buffered data from Receive
	readBuf bytes.Buffer
	done    bool

	// pipelineIDs maps PSRP pipeline UUIDs to WSMan command IDs.
	// This enables MultiplexedTransport: SendPipelineData looks up
	// the WSMan commandID so the <rsp:Stream> element gets the
	// correct CommandId attribute, routing stdin to the right pipeline.
	pipelineIDs sync.Map // uuid.UUID -> string (WSMan commandID)
}

// NewWSManTransport creates a transport that bridges WSMan to io.ReadWriter.
// The client, epr, and commandID can be set later via Configure if needed.
func NewWSManTransport(client PoolClient, epr *wsman.EndpointReference, commandID string) *WSManTransport {
	return &WSManTransport{
		client:    client,
		epr:       epr,
		commandID: commandID,
		ctx:       context.Background(),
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
	if client == nil {
		return 0, fmt.Errorf("transport not configured")
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := client.Send(ctx, epr, id, inputStream, p); err != nil {
		return 0, fmt.Errorf("wsman send: %w", err)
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
	t.readMu.Lock()
	defer t.readMu.Unlock()
	client, epr, id, _ := t.snapshot()
	if client == nil {
		return 0, fmt.Errorf("transport not configured")
	}
	// Check context first
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	// Return buffered data if available
	if t.readBuf.Len() > 0 {
		return t.readBuf.Read(p)
	}

	// Already done
	if t.done {
		return 0, io.EOF
	}

	// Poll for more data with retry loop
	// WSMan Receive is a long-poll but may return empty on timeout
	for {
		// Check context before each poll
		if err := ctx.Err(); err != nil {
			return 0, err
		}

		// Receive output for this command.
		// Note: For concurrent pipelines, the transport must be configured per-pipeline.
		result, err := client.Receive(ctx, epr, id)
		if err != nil {
			// A corrupt stream can leave a gap anywhere in the byte sequence.
			// Discard the response as a unit instead of splicing fragments.
			return 0, fmt.Errorf("wsman receive: %w", err)
		}

		// Buffer the stdout (already decoded from base64 by wsman.Client)
		if len(result.Stdout) > 0 {
			t.readBuf.Write(result.Stdout)
		}

		// Mark done if command completed
		if result.Done || result.CommandState == wsman.NsShell+"/CommandState/Done" {
			t.done = true
		}

		// Return buffered data if we got any
		if t.readBuf.Len() > 0 {
			return t.readBuf.Read(p)
		}

		// If done with no more data, return EOF
		if t.done {
			return 0, io.EOF
		}

		// No data yet, WSMan timed out - poll again
		// The WSMan Receive timeout is handled by the server (~60s)
		// so this loop won't spin, it just re-polls after timeout
	}
}

// Close signals the command to terminate.
func (t *WSManTransport) Close() error {
	client, epr, id, ctx := t.snapshot()
	if client == nil || id == "" {
		return nil
	}
	return client.Signal(ctx, epr, id, SignalTerminate)
}

// Configure sets the WSMan client and IDs for the transport.
// This allows the transport to be created before the shell/command are established.
func (t *WSManTransport) Configure(client PoolClient, epr *wsman.EndpointReference, commandID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.client = client
	t.epr = epr
	t.commandID = commandID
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
	t.pipelineIDs.Store(pipelineID, commandID)
}

// UnregisterPipeline removes the pipeline-to-commandID mapping.
// Call this during pipeline cleanup (before or after Signal/terminate).
func (t *WSManTransport) UnregisterPipeline(pipelineID uuid.UUID) {
	t.pipelineIDs.Delete(pipelineID)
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
	client, epr, _, _ := t.snapshot()
	if client == nil {
		return fmt.Errorf("transport not configured")
	}
	var cmd string
	var err error
	if id != uuid.Nil || stream != promptStream {
		cmd, err = t.commandForPipeline(id)
		if err != nil {
			return err
		}
	}
	if len(data) == 1 {
		err = client.Send(ctx, epr, cmd, stream, data[0])
	} else {
		err = client.SendMulti(ctx, epr, cmd, stream, data)
	}
	if err != nil {
		return fmt.Errorf("wsman send %s: %w", stream, err)
	}
	return nil
}

func (t *WSManTransport) commandForPipeline(id uuid.UUID) (string, error) {
	v, ok := t.pipelineIDs.Load(id)
	if !ok {
		return "", fmt.Errorf("unknown pipeline %s: not registered", id)
	}
	cmd, ok := v.(string)
	if !ok || cmd == "" {
		return "", fmt.Errorf("invalid command ID for pipeline %s", id)
	}
	return cmd, nil
}
