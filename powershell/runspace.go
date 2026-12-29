package powershell

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/smnsjas/go-psrp/wsman"
	"github.com/smnsjas/go-psrpcore/pipeline"
	"github.com/smnsjas/go-psrpcore/runspace"
)

const shellIDSelector = "ShellId"

// PoolClient defines the WSMan operations needed by RunspacePool.
type PoolClient interface {
	Create(ctx context.Context, options map[string]string, creationXML string) (*wsman.EndpointReference, error)
	Delete(ctx context.Context, epr *wsman.EndpointReference) error
	Command(ctx context.Context, epr *wsman.EndpointReference, commandID, arguments string) (string, error)
	Send(ctx context.Context, epr *wsman.EndpointReference, commandID, stream string, data []byte) error
	SendMulti(ctx context.Context, epr *wsman.EndpointReference, commandID, stream string, dataSlices [][]byte) error
	Receive(ctx context.Context, epr *wsman.EndpointReference, commandID string) (*wsman.ReceiveResult, error)
	Signal(ctx context.Context, epr *wsman.EndpointReference, commandID, code string) error
	Disconnect(ctx context.Context, epr *wsman.EndpointReference) error
	Reconnect(ctx context.Context, shellID string) error
	Connect(ctx context.Context, shellID string, connectXML string) ([]byte, error)
	CloseIdleConnections()
}

// Errors for RunspacePool operations.
var (
	ErrPoolNotOpened = errors.New("runspace pool not opened")
	ErrPoolClosed    = errors.New("runspace pool already closed")
)

// WSManBackend manages a PowerShell runspace pool over WSMan.
// It implements the RunspaceBackend interface.
type WSManBackend struct {
	mu sync.RWMutex

	client    PoolClient
	epr       *wsman.EndpointReference
	shellID   string // Kept for ShellID() compatibility and Reconnect
	opened    bool
	closed    bool
	transport *WSManTransport // Reference to the transport for configuration
	// idleTimeout is the WSMan shell idle timeout (ISO8601 duration string).
	idleTimeout string
	// resourceURI is the WSMan Resource URI (default: Microsoft.PowerShell)
	resourceURI string
}

// NewWSManBackend creates a new WSManBackend using the given WSMan client.
func NewWSManBackend(client PoolClient, transport *WSManTransport) *WSManBackend {
	return &WSManBackend{
		client:      client,
		transport:   transport,
		resourceURI: wsman.ResourceURIPowerShell, // Default
	}
}

// SetEPR sets the EndpointReference (used for cloning/worker creation).
func (b *WSManBackend) SetEPR(epr *wsman.EndpointReference) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.epr = epr
	// Extract ShellID from selectors if present
	for _, s := range epr.Selectors {
		if strings.EqualFold(s.Name, shellIDSelector) {
			b.shellID = s.Value
			break
		}
	}
}

// SetOpened sets the opened state (used for cloning/worker creation).
func (b *WSManBackend) SetOpened(opened bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.opened = opened
}

// SetResourceURI sets the WSMan ResourceURI (e.g. for JEA endpoints).
func (b *WSManBackend) SetResourceURI(uri string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.resourceURI = uri
}

// SetIdleTimeout sets the WSMan shell idle timeout (ISO8601 duration, e.g. "PT30M").
func (b *WSManBackend) SetIdleTimeout(duration string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.idleTimeout = duration
}

// ShellID returns the WSMan shell ID for this pool.
func (b *WSManBackend) ShellID() string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.shellID
}

// EPR returns the EndpointReference for this pool.
func (b *WSManBackend) EPR() *wsman.EndpointReference {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.epr
}

// Connect implements RunspaceBackend. For WSMan, the transport is already set up.
func (b *WSManBackend) Connect(_ context.Context) error {
	return nil
}

// Transport returns the underlying WSMan transport.
func (b *WSManBackend) Transport() io.ReadWriter {
	return b.transport
}

// Init initializes the WSMan shell and PSRP pool.
func (b *WSManBackend) Init(ctx context.Context, pool *runspace.Pool) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed {
		return ErrPoolClosed
	}
	if b.opened {
		return nil // Already opened
	}

	// 1. Get Handshake fragments from PSRP pool
	frags, err := pool.GetHandshakeFragments()
	if err != nil {
		return err
	}
	creationXML := base64.StdEncoding.EncodeToString(frags)

	// 2. Create WSMan Shell
	// Add protocolversion option as required by PSRP
	options := map[string]string{
		"protocolversion": "2.3",
	}
	if b.idleTimeout != "" {
		options["IdleTimeout"] = b.idleTimeout
	}
	// Inject ResourceURI if custom
	if b.resourceURI != "" && b.resourceURI != wsman.ResourceURIPowerShell {
		options["ResourceURI"] = b.resourceURI
	}

	epr, err := b.client.Create(ctx, options, creationXML)
	if err != nil {
		return err
	}

	if epr == nil {
		return errors.New("create returned no endpoint reference")
	}
	epr.ResourceURI = b.resourceURI
	b.transport.Configure(b.client, epr, "")
	var shell string
	for _, sel := range epr.Selectors {
		if sel.Name == shellIDSelector {
			shell = sel.Value
			break
		}
	}
	if shell == "" {
		err = errors.New("create returned no ShellId")
	} else {
		pool.SkipHandshakeSend = true
		err = pool.Open(ctx)
	}
	if err != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return errors.Join(err, b.client.Delete(cleanup, epr))
	}
	b.epr, b.shellID, b.opened = epr, shell, true
	return nil
}

// Close terminates all pipelines and closes the WSMan shell.
func (b *WSManBackend) Close(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if !b.opened {
		return ErrPoolNotOpened
	}
	if b.closed {
		return nil // Already closed
	}

	err := b.client.Delete(ctx, b.epr)
	if err != nil {
		return err
	}

	b.closed = true
	return nil
}

// CloseIdleConnections closes any idle transport connections.
func (b *WSManBackend) CloseIdleConnections() {
	if b.client != nil {
		b.client.CloseIdleConnections()
	}
}

// SupportsPSRPKeepalive returns false for WSMan.
// WSMan uses WS-MAN level keepalive via WSMAN_CMDSHELL_OPTION_KEEPALIVE on Receive operations,
// not PSRP-level GET_AVAILABLE_RUNSPACES messages.
func (b *WSManBackend) SupportsPSRPKeepalive() bool {
	return false
}

// Disconnect disconnects the WSMan shell.
func (b *WSManBackend) Disconnect(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed {
		return ErrPoolClosed
	}
	if !b.opened {
		return ErrPoolNotOpened
	}

	// Call WSMan Disconnect
	if err := b.client.Disconnect(ctx, b.epr); err != nil {
		return err
	}

	// Mark as closed/disconnected locally (we can't use it anymore until reconnect)
	b.closed = true
	b.opened = false
	return nil
}

// Reconnect reconnects the WSMan shell.
// This is a stub for the interface, but typically Reconnect creates a new client state.
// Here we just proxy.
func (b *WSManBackend) Reconnect(ctx context.Context, shellID string) error {
	return b.client.Reconnect(ctx, shellID)
}

// Reattach connects to an existing disconnected shell using WSManConnectShellEx semantics.
// This is for NEW clients connecting to a session that was disconnected.
func (b *WSManBackend) Reattach(ctx context.Context, pool *runspace.Pool, shellID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.opened || b.closed || shellID == "" {
		return errors.New("reattach requires a new backend and shell ID")
	}
	frags, err := pool.GetConnectHandshakeFragments()
	if err != nil {
		return fmt.Errorf("get connect fragments: %w", err)
	}
	payload := base64.StdEncoding.EncodeToString(frags)
	var data []byte
	if client, ok := b.client.(interface {
		ConnectWithResourceURI(context.Context, string, string, string) ([]byte, error)
	}); ok {
		data, err = client.ConnectWithResourceURI(ctx, shellID, payload, b.resourceURI)
	} else if b.resourceURI == wsman.ResourceURIPowerShell {
		data, err = b.client.Connect(ctx, shellID, payload)
	} else {
		return errors.New("WSMan client cannot reattach to a custom resource URI")
	}
	if err != nil {
		return fmt.Errorf("wsman connect: %w", err)
	}
	if err = pool.ProcessConnectResponse(data); err != nil {
		return fmt.Errorf("process connect response: %w", err)
	}
	epr := &wsman.EndpointReference{ResourceURI: b.resourceURI, Selectors: []wsman.Selector{{Name: shellIDSelector, Value: shellID}}}
	b.transport.Configure(b.client, epr, "")
	if _, err := pool.ReceiveApplicationPrivateData(ctx); err != nil {
		return fmt.Errorf("finish WSMan connect: %w", err)
	}
	b.epr = epr
	b.shellID, b.opened = shellID, true
	return nil
}

// PreparePipeline creates the WSMan command and returns a per-pipeline transport.
func (b *WSManBackend) PreparePipeline(ctx context.Context, p *pipeline.Pipeline, payload string) (io.Reader, func(), error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if !b.opened {
		return nil, nil, ErrPoolNotOpened
	}
	if b.closed {
		return nil, nil, ErrPoolClosed
	}

	// 1. Create WSMan Command (Pipeline)
	// We use the ID from the pipeline to ensure proper routing of Receive responses
	pipelineID := strings.ToUpper(p.ID().String())

	returnedID, err := b.client.Command(ctx, b.epr, pipelineID, payload)
	if err != nil {
		return nil, nil, fmt.Errorf("create wsman command: %w", err)
	}

	if returnedID == "" {
		return nil, nil, errors.New("create command returned no CommandId")
	}

	// 2. Register the pipeline ID → WSMan commandID mapping on the pool transport.
	// This enables MultiplexedTransport.SendPipelineData to route PIPELINE_INPUT
	// messages with the correct CommandId attribute in the WSMan <rsp:Stream> element.
	b.transport.RegisterPipeline(p.ID(), returnedID)

	// 3. Create a per-pipeline transport for receiving
	// Each pipeline gets its own transport with its specific commandID
	// This allows concurrent pipelines to receive independently
	pipelineTransport := NewWSManTransport(b.client, b.epr, returnedID)
	pipelineTransport.SetContext(ctx)

	epr := b.epr
	cleanup := sync.OnceFunc(func() {
		b.transport.UnregisterPipeline(p.ID())
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = b.client.Signal(cleanCtx, epr, returnedID, wsman.SignalTerminate)
	})

	// 4. Skip PSRP Invoke Send
	// Since we sent the CreatePipeline message in the WSMan Command arguments,
	// we must tell go-psrpcore NOT to send it again over the transport.
	p.SkipInvokeSend()

	return pipelineTransport, cleanup, nil
}
