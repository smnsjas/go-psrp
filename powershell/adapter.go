// Package powershell provides the bridge between WSMan transport and go-psrpcore.
package powershell

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/smnsjas/go-psrp/wsman"
)

// WSManClient defines the WSMan operations needed by the adapter.
type WSManClient interface {
	Send(ctx context.Context, epr *wsman.EndpointReference, commandID, stream string, data []byte) error
	Receive(ctx context.Context, epr *wsman.EndpointReference, commandID string) (*wsman.ReceiveResult, error)
}

// Adapter bridges WSMan's request/response model to go-psrpcore's io.ReadWriter interface.
// It handles the conversion between WSMan Send/Receive and streaming I/O.
type Adapter struct {
	mu      sync.Mutex // protects ctx
	writeMu sync.Mutex
	reader  commandReader

	client    WSManClient
	epr       *wsman.EndpointReference
	commandID string

	ctx context.Context
}

// NewAdapter creates a new adapter for the given WSMan client and command.
func NewAdapter(client WSManClient, epr *wsman.EndpointReference, commandID string) *Adapter {
	return &Adapter{
		client:    client,
		epr:       epr,
		commandID: commandID,
		ctx:       context.Background(),
	}
}

// SetContext sets the context for subsequent operations.
func (a *Adapter) SetContext(ctx context.Context) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ctx = ctx
}

func (a *Adapter) context() context.Context {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ctx
}

// Write sends data to the command's stdin stream via WSMan Send.
// Implements io.Writer.
func (a *Adapter) Write(p []byte) (int, error) {
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	if a.client == nil || a.epr == nil {
		return 0, errors.New("transport not configured")
	}
	ctx := a.context()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := a.client.Send(ctx, a.epr, a.commandID, inputStream, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Read polls for stdout until data arrives, the command ends or the context
// is canceled. A pending read does not prevent writing input to the command.
func (a *Adapter) Read(p []byte) (int, error) {
	return a.reader.read(a.context(), p, a.client, a.epr, a.commandID)
}

// commandReader owns the unread output and end-of-stream state of one WSMan command.
type commandReader struct {
	mu      sync.Mutex
	pending bytes.Buffer
	done    bool
}

func (r *commandReader) read(ctx context.Context, p []byte, client WSManClient, epr *wsman.EndpointReference, id string) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if client == nil || epr == nil {
		return 0, errors.New("transport not configured")
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if r.pending.Len() > 0 {
			return r.pending.Read(p)
		}
		if r.done {
			return 0, io.EOF
		}

		result, err := client.Receive(ctx, epr, id)
		if err != nil {
			// A gap in a PSRP fragment invalidates the entire response.
			return 0, fmt.Errorf("wsman receive: %w", err)
		}
		if result == nil {
			return 0, errors.New("wsman receive: missing response")
		}
		r.done = result.Done || result.CommandState == wsman.NsShell+"/CommandState/Done" || result.CommandState == "Done"
		if len(result.Stdout) == 0 {
			// An operation timeout is an empty poll (MS-WSMV 3.1.4.14).
			continue
		}
		n := copy(p, result.Stdout)
		if n < len(result.Stdout) {
			r.pending.Write(result.Stdout[n:])
		}
		return n, nil
	}
}
