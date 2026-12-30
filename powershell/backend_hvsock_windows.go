//go:build windows

package powershell

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"sync"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrp/hvsock"
	"github.com/smnsjas/go-psrpcore/pipeline"
	"github.com/smnsjas/go-psrpcore/runspace"
)

var hvDebug = os.Getenv("PSRP_DEBUG") != ""

func hvDebugf(format string, args ...interface{}) {
	if hvDebug {
		log.Printf("[hvsock-backend] "+format, args...)
	}
}

type HvSocketBackend struct {
	mu sync.Mutex

	vmID       uuid.UUID
	domain     string
	username   string
	password   string
	configName string
	options    hvsock.Options

	adapter *hvOutOfProcAdapter
	pool    *runspace.Pool
	poolID  uuid.UUID

	connected bool
	closed    bool
}

func NewHvSocketBackend(vmID uuid.UUID, domain, username, password, configName string, poolID uuid.UUID) *HvSocketBackend {
	return &HvSocketBackend{
		vmID:       vmID,
		domain:     domain,
		username:   username,
		password:   password,
		configName: configName,
		poolID:     poolID,
	}
}

// SetOptions configures authentication and packet timeouts before Connect.
func (b *HvSocketBackend) SetOptions(opts hvsock.Options) error {
	if err := opts.Validate(); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return ErrPoolClosed
	}
	if b.connected {
		return errors.New("hvsock: cannot change options while connected")
	}
	b.options = opts
	return nil
}

func (b *HvSocketBackend) Connect(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.connected {
		return nil
	}
	if b.closed {
		return ErrPoolClosed
	}

	hvDebugf("Connecting to VM %s", b.vmID)
	conn, err := hvsock.ConnectAndAuthenticateWithOptions(ctx, b.vmID, b.domain, b.username, b.password, b.configName, b.options)
	if err != nil {
		return fmt.Errorf("hvsock connect: %w", err)
	}

	// The authentication stage clears its deadline before handing off the socket.
	b.adapter = newHvOutOfProcAdapter(conn, b.options, maxHvPendingPackets)
	hvDebugf("HvSocket adapter ready for pool %s", b.poolID)
	b.connected = true
	return nil
}

func (b *HvSocketBackend) Transport() io.ReadWriter {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.adapter == nil {
		return nil
	}
	return b.adapter
}

func (b *HvSocketBackend) Init(ctx context.Context, pool *runspace.Pool) error {
	b.mu.Lock()
	if !b.connected {
		b.mu.Unlock()
		return fmt.Errorf("backend not connected")
	}
	adapter := b.adapter
	b.mu.Unlock()

	hvDebugf("Opening PSRP pool...")
	err := pool.Open(ctx)
	if err != nil {
		hvDebugf("PSRP pool startup failed")
		b.mu.Lock()
		if b.adapter == adapter {
			b.connected = false
			b.adapter = nil
			b.pool = nil
		}
		b.mu.Unlock()
		return errors.Join(err, adapter.Close())
	}
	b.mu.Lock()
	if b.closed || !b.connected || b.adapter != adapter {
		b.mu.Unlock()
		return ErrPoolClosed
	}
	b.pool = pool
	b.mu.Unlock()
	hvDebugf("Pool.Open succeeded")
	return nil
}

// ShellID returns the implementation identifier.
func (b *HvSocketBackend) ShellID() string {
	return b.poolID.String()
}

// Reattach connects to an existing runspace pool on the VM.
// shellID is ignored for HvSocket as the connection is defined by VMID/ConfigName.
func (b *HvSocketBackend) Reattach(ctx context.Context, pool *runspace.Pool, _ string) error {
	// A lost HvSocket connection usually destroys the server-side session.
	// Shut the old transport down and establish a new PSRP pool.
	b.mu.Lock()
	oldAdapter := b.adapter
	b.connected = false
	b.adapter = nil
	b.pool = nil
	b.mu.Unlock()
	if oldAdapter != nil {
		if err := oldAdapter.Close(); err != nil {
			return fmt.Errorf("close previous socket: %w", err)
		}
	}
	if err := b.Connect(ctx); err != nil {
		return fmt.Errorf("connect socket: %w", err)
	}
	pool.SetTransport(b.Transport())
	if err := b.Init(ctx, pool); err != nil {
		return fmt.Errorf("pool open: %w", err)
	}
	return nil
}

func (b *HvSocketBackend) PreparePipeline(ctx context.Context, p *pipeline.Pipeline, _ string) (io.Reader, func(), error) {
	b.mu.Lock()
	adapter, pool := b.adapter, b.pool
	b.mu.Unlock()
	if adapter == nil || pool == nil {
		return nil, nil, ErrPoolNotOpened
	}
	active := func() bool {
		b.mu.Lock()
		current := b.connected && !b.closed && b.adapter == adapter && b.pool == pool
		b.mu.Unlock()
		return current && pool.State() == runspace.StateOpened
	}
	// The adapter handles all output. The cleanup targets the original socket
	// and pipeline, even when a later session has reconnected to the same VM.
	cleanup := sync.OnceFunc(func() {
		if err := adapter.finishPipeline(ctx, p, active); err != nil && active() {
			hvDebugf("Unconfirmed cleanup for pipeline %s; retiring the original socket", p.ID())
			_ = adapter.Close()
		}
	})
	return nil, cleanup, nil
}

// SupportsPSRPKeepalive returns true for HvSocket.
// HvSocket uses OUT-OF-PROC transport which supports PSRP-level keepalive messages.
func (b *HvSocketBackend) SupportsPSRPKeepalive() bool {
	return true
}

func (b *HvSocketBackend) Close(_ context.Context) error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	adapter := b.adapter
	b.closed = true
	b.connected = false
	b.adapter = nil
	b.pool = nil
	b.mu.Unlock()

	if adapter != nil {
		return adapter.Close()
	}
	return nil
}
