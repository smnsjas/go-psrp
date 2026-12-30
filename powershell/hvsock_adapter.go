package powershell

import (
	"cmp"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrp/hvsock"
	"github.com/smnsjas/go-psrpcore/outofproc"
	"github.com/smnsjas/go-psrpcore/pipeline"
)

const (
	maxHvPendingPackets   = 256
	defaultHvWriteTimeout = 30 * time.Second
	hvStopTimeout         = 2 * time.Second
)

// The shared adapter owns packet reception, correlated acknowledgments and
// graceful command/session close. Only framing and timeout policy are HV-specific.
type hvOutOfProcAdapter struct {
	*outofproc.Adapter
	ctx                       context.Context
	cancel                    context.CancelFunc
	writeSlot                 chan struct{}
	readTimeout, writeTimeout time.Duration
}

func newHvOutOfProcAdapter(socket net.Conn, opts hvsock.Options, packetLimit int) *hvOutOfProcAdapter {
	ctx, cancel := context.WithCancel(context.Background())
	frame := &hvPacketReadWriter{r: socket, w: socket}
	tr := outofproc.NewTransportWithReadInterrupt(frame, hvSocketWriter{socket}, socket.Close)
	core := outofproc.NewAdapterWithContext(ctx, tr, uuid.Nil)
	core.SetPendingPacketLimit(packetLimit)
	timeout := cmp.Or(opts.WriteTimeout, defaultHvWriteTimeout)
	core.SetAckTimeout(timeout)
	return &hvOutOfProcAdapter{
		Adapter:      core,
		ctx:          ctx,
		cancel:       cancel,
		writeSlot:    make(chan struct{}, 1),
		readTimeout:  opts.ReadIdleTimeout,
		writeTimeout: timeout,
	}
}

// A failed overlapped send can leave the socket unusable even if no bytes
// were reported. Discard it instead of issuing another frame on it.
type hvSocketWriter struct{ net.Conn }

func (w hvSocketWriter) Write(p []byte) (int, error) {
	n, err := w.Conn.Write(p)
	if err != nil || n != len(p) {
		_ = w.Close()
		if err == nil {
			err = io.ErrShortWrite
		}
	}
	return n, err
}

func (a *hvOutOfProcAdapter) Read(p []byte) (int, error) {
	return a.ReadContext(context.Background(), p)
}

func (a *hvOutOfProcAdapter) ReadContext(ctx context.Context, p []byte) (int, error) {
	if a.readTimeout <= 0 {
		return a.Adapter.ReadContext(ctx, p)
	}
	idle, cancel := context.WithTimeoutCause(ctx, a.readTimeout, os.ErrDeadlineExceeded)
	defer cancel()
	n, err := a.Adapter.ReadContext(idle, p)
	if errors.Is(err, context.DeadlineExceeded) && context.Cause(idle) == os.ErrDeadlineExceeded {
		return n, os.ErrDeadlineExceeded
	}
	return n, err
}

func (a *hvOutOfProcAdapter) Write(p []byte) (int, error)    { return a.WriteContext(a.ctx, p) }
func (a *hvOutOfProcAdapter) SendCommand(id uuid.UUID) error { return a.SendCommandContext(a.ctx, id) }

func (a *hvOutOfProcAdapter) SendCommandContext(ctx context.Context, id uuid.UUID) error {
	ctx, cancel := context.WithTimeout(ctx, a.writeTimeout)
	defer cancel()
	if err := a.acquireControl(ctx); err != nil {
		return err
	}
	defer func() { <-a.writeSlot }()
	return a.Adapter.SendCommandContext(ctx, id)
}

// Serialize command creation and stop, including the check for detachment
// after a queued stop. Data and keepalive replies use independent core slots.
func (a *hvOutOfProcAdapter) acquireControl(ctx context.Context) error {
	select {
	case a.writeSlot <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-a.ctx.Done():
		return a.ctx.Err()
	}
}

func (a *hvOutOfProcAdapter) finishPipeline(ctx context.Context, p *pipeline.Pipeline, active func() bool) error {
	if err := a.stopFailedPipeline(ctx, p, active); err != nil {
		return err
	}
	if !active() || a.ctx.Err() != nil {
		return nil
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), hvStopTimeout)
	defer cancel()
	return a.ClosePipelineContext(cleanup, p.ID())
}

func (a *hvOutOfProcAdapter) stopFailedPipeline(ctx context.Context, p *pipeline.Pipeline, active func() bool) error {
	if p.State() != pipeline.StateFailed || a.ctx.Err() != nil || !active() {
		return nil
	}
	if err := p.Wait(); err != nil {
		text := err.Error()
		if text == "pipeline failed on server" || strings.HasPrefix(text, "pipeline failed: ") {
			return nil
		}
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), hvStopTimeout)
	defer cancel()
	return a.signalAndWait(cleanup, p.ID(), active)
}

func (a *hvOutOfProcAdapter) signalAndWait(ctx context.Context, id uuid.UUID, active func() bool) error {
	if err := a.acquireControl(ctx); err != nil {
		return err
	}
	defer func() { <-a.writeSlot }()
	if !active() {
		return nil
	}
	return a.SignalPipeline(ctx, id)
}

func (a *hvOutOfProcAdapter) CloseRunspace(ctx context.Context, id uuid.UUID) error {
	// A stalled session already retired its physical socket. Pool.Close
	// must still finish local cleanup without attempting another exchange.
	if a.ctx.Err() != nil {
		return nil
	}
	return a.Adapter.CloseRunspace(ctx, id)
}

func (a *hvOutOfProcAdapter) Close() error {
	a.cancel()
	err := a.Adapter.Close()
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}
