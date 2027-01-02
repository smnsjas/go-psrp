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

	"github.com/google/uuid"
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
	receiver  PoolClient
	pool      *runspace.Pool
	epr       *wsman.EndpointReference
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

// SetPoolReceiver selects a separate connection for shell-level Receive
// after the handshake. Call before Init or Reattach. A nil receiver uses
// the original connection for all operations.
func (b *WSManBackend) SetPoolReceiver(receiver PoolClient) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.receiver = receiver
}

// SetEPR sets the EndpointReference (used for cloning/worker creation).
// A missing or ambiguous shell selector clears the current endpoint.
func (b *WSManBackend) SetEPR(epr *wsman.EndpointReference) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if epr.ShellID() == "" {
		epr = nil
	}
	b.epr = epr
	if b.transport != nil {
		b.transport.Configure(b.commandClient(), epr, "")
	}
}

// SetOpened sets the opened state (used for cloning/worker creation).
func (b *WSManBackend) SetOpened(opened bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.opened = opened
}

// Cloned backends can receive the open flag and endpoint in either order.
// The caller holds b.mu.
func (b *WSManBackend) hasShell() bool {
	return b.opened && b.epr != nil
}

// The caller holds b.mu. The server can detach a pool independently of
// the client's Disconnect request.
func (b *WSManBackend) detached() bool {
	return b.pool != nil && b.pool.State() == runspace.StateDisconnected
}

func (b *WSManBackend) checkShell(epr *wsman.EndpointReference) error {
	if b.closed || b.epr != epr || b.detached() {
		return ErrPoolClosed
	}
	if !b.hasShell() || b.transport == nil {
		return ErrPoolNotOpened
	}
	return nil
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
	return b.epr.ShellID()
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
	if b.hasShell() {
		return nil // Already opened
	}

	// 1. Get Handshake fragments from PSRP pool
	frags, err := pool.GetHandshakeFragments()
	if err != nil {
		return err
	}
	creationXML := base64.StdEncoding.EncodeToString(frags)

	// 2. Create WSMan Shell
	// Match PowerShell's lowercase startup option and go-psrpcore's
	// SESSION_CAPABILITY. The older MS-PSRP Create table ends at 2.2.
	options := map[string]string{
		"protocolversion": runspace.ClientProtocolVersion,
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

	if epr.ShellID() == "" {
		return errors.New("create returned no unique ShellId")
	}
	epr.ResourceURI = b.resourceURI
	b.transport.Configure(b.client, epr, "")
	pool.SkipHandshakeSend = true
	if err := pool.Open(ctx); err != nil {
		b.transport.Configure(nil, nil, "")
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return errors.Join(err, b.client.Delete(cleanup, epr))
	}
	b.publishShell(pool, epr)
	return nil
}

// The handshake owns b.mu and uses the original client, including any
// startup host replies. Install lifecycle checks only once it succeeds.
func (b *WSManBackend) publishShell(pool *runspace.Pool, epr *wsman.EndpointReference) {
	b.pool, b.epr, b.opened = pool, epr, true
	b.transport.setClient(b.commandClient())
}

// Close terminates all pipelines and closes the WSMan shell.
func (b *WSManBackend) Close(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if !b.hasShell() {
		return ErrPoolNotOpened
	}
	if b.closed || b.detached() {
		return nil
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
	if !b.hasShell() {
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

// Reconnect sends a WSMan Reconnect on the configured resource for a caller
// that still holds the protocol state. It does not reopen a retired backend.
// To rebuild the pool, use Reattach on a new backend.
func (b *WSManBackend) Reconnect(ctx context.Context, shellID string) error {
	b.mu.RLock()
	uri := b.resourceURI
	b.mu.RUnlock()
	if uri == wsman.ResourceURIPowerShell {
		return b.client.Reconnect(ctx, shellID)
	}
	client, ok := b.client.(interface {
		ReconnectWithResourceURI(context.Context, string, string) error
	})
	if !ok {
		return errors.New("WSMan client cannot reconnect to a custom resource URI")
	}
	return client.ReconnectWithResourceURI(ctx, shellID, uri)
}

// Reattach connects to an existing disconnected shell using WSManConnectShellEx semantics.
// This is for NEW clients connecting to a session that was disconnected.
func (b *WSManBackend) Reattach(ctx context.Context, pool *runspace.Pool, shellID string) (err error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.opened || b.closed || shellID == "" {
		return errors.New("reattach requires a new backend and shell ID")
	}
	frags, err := pool.GetConnectHandshakeFragments()
	if err != nil {
		return fmt.Errorf("get connect fragments: %w", err)
	}
	// This local pool now owns a single Connect attempt. Failing it must
	// not destroy an existing remote shell owned by the previous client.
	defer func() {
		if err != nil {
			pool.Fail(err)
		}
	}()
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
	// Connect attached an existing shell. If PSRP negotiation fails, detach
	// it again so the owner can retry without losing the running commands.
	epr := &wsman.EndpointReference{ResourceURI: b.resourceURI, Selectors: []wsman.Selector{{Name: shellIDSelector, Value: shellID}}}
	rollback := func(cause error) error {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := b.client.Disconnect(cleanup, epr); err != nil {
			return errors.Join(cause, fmt.Errorf("disconnect after failed reattach: %w", err))
		}
		return cause
	}
	if err = pool.ProcessConnectResponse(data); err != nil {
		return rollback(fmt.Errorf("process connect response: %w", err))
	}
	b.transport.Configure(b.client, epr, "")
	if _, err := pool.ReceiveApplicationPrivateData(ctx); err != nil {
		b.transport.Configure(nil, nil, "")
		return rollback(fmt.Errorf("finish WSMan connect: %w", err))
	}
	b.publishShell(pool, epr)
	return nil
}

// PreparePipeline creates the WSMan command and returns a per-pipeline transport.
func (b *WSManBackend) PreparePipeline(ctx context.Context, p *pipeline.Pipeline, payload string) (io.Reader, func(), error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if err := b.checkShell(b.epr); err != nil {
		return nil, nil, err
	}

	pipelineID := strings.ToUpper(p.ID().String())
	returnedID, err := b.client.Command(ctx, b.epr, pipelineID, payload)
	if err != nil {
		return nil, nil, fmt.Errorf("create wsman command: %w", err)
	}

	if !wsman.ValidCommandID(returnedID) {
		return nil, nil, errors.New("create command returned no valid CommandId")
	}

	// Command already sent CREATE_PIPELINE in its arguments.
	p.SkipInvokeSend()
	reader, release := b.bindPipeline(ctx, p.ID(), returnedID)
	return reader, release, nil
}

// AttachPipeline connects a saved command to its original PSRP pipeline ID.
// The caller must release the reader after consuming the command's output.
func (b *WSManBackend) AttachPipeline(ctx context.Context, id uuid.UUID, commandID string) (*WSManTransport, func(), error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if err := b.checkShell(b.epr); err != nil {
		return nil, nil, err
	}
	if id == uuid.Nil || !wsman.ValidCommandID(commandID) {
		return nil, nil, errors.New("invalid pipeline or command ID")
	}
	client, ok := b.client.(interface {
		ConnectCommand(context.Context, string, string, string) error
	})
	if !ok {
		return nil, nil, errors.New("WSMan client cannot attach a saved command")
	}
	if err := client.ConnectCommand(ctx, b.epr.ShellID(), b.epr.ResourceURI, commandID); err != nil {
		return nil, nil, fmt.Errorf("attach saved command: %w", err)
	}
	reader, release := b.bindPipeline(ctx, id, commandID)
	return reader, release, nil
}

// bindPipeline routes input and host replies through the pool while giving
// each command its own Receive stream. The caller holds b.mu for reading.
func (b *WSManBackend) bindPipeline(ctx context.Context, id uuid.UUID, commandID string) (*WSManTransport, func()) {
	epr := b.epr
	client := b.commandClient()
	b.transport.RegisterPipeline(id, commandID)
	reader := NewWSManTransport(client, epr, commandID)
	reader.SetContext(ctx)
	return reader, sync.OnceFunc(func() {
		b.transport.UnregisterPipeline(id)
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = client.Signal(cleanCtx, epr, commandID, wsman.SignalTerminate)
	})
}

// Serialize writes with Disconnect and Delete, never the long-running Receive.
type shellClient struct {
	PoolClient
	backend *WSManBackend
}

func (b *WSManBackend) commandClient() *shellClient {
	return &shellClient{PoolClient: b.client, backend: b}
}

func (c *shellClient) Receive(ctx context.Context, epr *wsman.EndpointReference, id string) (*wsman.ReceiveResult, error) {
	b := c.backend
	b.mu.RLock()
	reader := c.PoolClient
	if id == "" && b.receiver != nil {
		reader = b.receiver
	}
	err := b.checkShell(epr)
	b.mu.RUnlock()
	var result *wsman.ReceiveResult
	if err == nil {
		result, err = reader.Receive(ctx, epr, id)
	}
	if id == "" {
		// A pending poll can fail while the service acknowledges Disconnect.
		// Wait for the pool to cancel its dispatcher before returning the
		// late result, otherwise it could break a recoverable session.
		b.mu.RLock()
		detached := b.closed && !b.opened && b.epr == epr && b.receiver != nil &&
			b.pool != nil && b.pool.State() == runspace.StateOpened
		b.mu.RUnlock()
		if detached && ctx.Done() != nil {
			<-ctx.Done()
			return nil, ctx.Err()
		}
	}
	return result, err
}

func (c *shellClient) Send(ctx context.Context, epr *wsman.EndpointReference, id, stream string, data []byte) error {
	return c.SendMulti(ctx, epr, id, stream, [][]byte{data})
}

func (c *shellClient) SendMulti(ctx context.Context, epr *wsman.EndpointReference, id, stream string, data [][]byte) error {
	b := c.backend
	b.mu.RLock()
	pool := b.pool
	err := b.checkShell(epr)
	if err == nil {
		if len(data) == 1 {
			err = c.PoolClient.Send(ctx, epr, id, stream, data[0])
		} else {
			err = c.PoolClient.SendMulti(ctx, epr, id, stream, data)
		}
	}
	b.mu.RUnlock()
	// Failing a pool can run user callbacks. Never hold b.mu across them.
	if id == "" && pool != nil && wsman.IsFault(err) {
		pool.Fail(err)
	}
	return err
}

func (c *shellClient) Signal(ctx context.Context, epr *wsman.EndpointReference, commandID, code string) error {
	b := c.backend
	b.mu.RLock()
	defer b.mu.RUnlock()
	if err := b.checkShell(epr); err != nil {
		return err
	}
	return c.PoolClient.Signal(ctx, epr, commandID, code)
}

// A server-initiated detach closes the pool transport. Remember it before
// local pool cleanup can change Disconnected to Closed.
func (c *shellClient) closePool(epr *wsman.EndpointReference) {
	b := c.backend
	b.mu.Lock()
	defer b.mu.Unlock()
	// Core calls the shell transport's Close on disconnect. A concurrent
	// local Close can already have advanced the pool to StateClosed.
	if b.epr == epr {
		b.closed = true
	}
}
