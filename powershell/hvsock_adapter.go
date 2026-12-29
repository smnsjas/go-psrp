package powershell

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrp/hvsock"
	"github.com/smnsjas/go-psrpcore/outofproc"
	"github.com/smnsjas/go-psrpcore/pipeline"
)

type hvOutOfProcAdapter struct {
	transport *outofproc.Transport
	socket    net.Conn
	writeSlot chan struct{}

	readMu   sync.Mutex
	notifyCh chan struct{}
	spaceCh  chan struct{}

	pending         [][]byte
	pendingBytes    int
	pendingOffset   int
	maxPendingBytes int
	closed          bool
	readErr         error

	ctx    context.Context
	cancel context.CancelFunc

	readLoopDone chan struct{}
	closeOnce    sync.Once
	closeErr     error

	signalMu   sync.Mutex
	signalAcks map[uuid.UUID]chan struct{}

	readTimeout  time.Duration
	writeTimeout time.Duration
}

const (
	maxHvPendingBytes     = 4 << 20
	maxHvPendingPackets   = 256
	defaultHvWriteTimeout = 30 * time.Second
	hvStopTimeout         = 2 * time.Second
)

func newHvOutOfProcAdapter(
	socket net.Conn, opts hvsock.Options, maxPendingBytes int,
) *hvOutOfProcAdapter {
	adapterCtx, cancel := context.WithCancel(context.Background())
	a := &hvOutOfProcAdapter{
		transport:       outofproc.NewTransportFromReadWriter(&hvPacketReadWriter{r: socket, w: socket}),
		writeSlot:       make(chan struct{}, 1),
		signalAcks:      make(map[uuid.UUID]chan struct{}),
		socket:          socket,
		maxPendingBytes: maxPendingBytes,
		spaceCh:         make(chan struct{}, 1),
		pending:         make([][]byte, 0, 16),
		notifyCh:        make(chan struct{}, 1),
		ctx:             adapterCtx,
		cancel:          cancel,
		readLoopDone:    make(chan struct{}),
		readTimeout:     opts.ReadIdleTimeout,
		writeTimeout:    cmp.Or(opts.WriteTimeout, defaultHvWriteTimeout),
	}

	go a.readLoop()
	return a
}

func (a *hvOutOfProcAdapter) readLoop() {
	defer func() {
		a.readMu.Lock()
		a.closed = true
		a.readMu.Unlock()
		close(a.readLoopDone)
	}()

	for {
		select {
		case <-a.ctx.Done():
			return
		default:
		}

		packet, err := a.transport.ReceivePacket()
		if err != nil {
			a.setReadError(err)
			return
		}

		switch packet.Type {
		case outofproc.PacketTypeData:
			if err := a.enqueue(packet.Data); err != nil {
				a.setReadError(err)
				return
			}
			// The Hyper-V server uses PowerShell's OutOfProcessMediatorBase.
			// Only that server sends DataAck. Backpressure comes from enqueue.
		case outofproc.PacketTypeSignalAck:
			a.signalMu.Lock()
			if ack := a.signalAcks[packet.PSGuid]; ack != nil {
				select {
				case ack <- struct{}{}:
				default:
				}
			}
			a.signalMu.Unlock()
		case outofproc.PacketTypeClose:
			_ = a.writePacket(a.ctx, func() error { return a.transport.SendCloseAck(packet.PSGuid) })
		case outofproc.PacketTypeSignal:
			_ = a.writePacket(a.ctx, func() error { return a.transport.SendSignalAck(packet.PSGuid) })
		}
	}
}

func (a *hvOutOfProcAdapter) setReadError(err error) {
	a.readMu.Lock()
	a.readErr = err
	a.readMu.Unlock()
}

func (a *hvOutOfProcAdapter) enqueue(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	if len(data) > a.maxPendingBytes {
		return fmt.Errorf("HvSocket data packet exceeds %d bytes", a.maxPendingBytes)
	}
	for {
		a.readMu.Lock()
		if len(a.pending) < maxHvPendingPackets && len(data) <= a.maxPendingBytes-a.pendingBytes {
			a.pending = append(a.pending, data)
			a.pendingBytes += len(data)
			a.readMu.Unlock()
			select {
			case a.notifyCh <- struct{}{}:
			default:
			}
			return nil
		}
		a.readMu.Unlock()
		select {
		case <-a.spaceCh:
		case <-a.ctx.Done():
			return a.ctx.Err()
		}
	}
}

func (a *hvOutOfProcAdapter) Read(p []byte) (int, error) {
	return a.ReadContext(context.Background(), p)
}

func (a *hvOutOfProcAdapter) ReadContext(ctx context.Context, p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	var timeout <-chan time.Time
	if a.readTimeout > 0 {
		timer := time.NewTimer(a.readTimeout)
		defer timer.Stop()
		timeout = timer.C
	}

	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		a.readMu.Lock()
		if len(a.pending) > 0 {
			whole := len(a.pending[0])
			n := copy(p, a.pending[0][a.pendingOffset:])
			a.pendingOffset += n
			if a.pendingOffset == whole {
				a.pendingOffset = 0
				a.pending[0] = nil
				a.pending = a.pending[1:]
				a.pendingBytes -= whole
			}
			a.readMu.Unlock()
			select {
			case a.spaceCh <- struct{}{}:
			default:
			}
			return n, nil
		}
		err, closed := a.readErr, a.closed
		a.readMu.Unlock()
		if err != nil {
			return 0, err
		}
		if closed {
			return 0, io.EOF
		}
		select {
		case <-a.notifyCh:
		case <-a.readLoopDone:
		case <-timeout:
			return 0, fmt.Errorf("HvSocket read idle for %s: %w", a.readTimeout, os.ErrDeadlineExceeded)
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-a.ctx.Done():
			return 0, a.ctx.Err()
		}
	}
}

func (a *hvOutOfProcAdapter) Write(p []byte) (int, error) {
	return a.WriteContext(context.Background(), p)
}

func (a *hvOutOfProcAdapter) WriteContext(ctx context.Context, p []byte) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := a.ctx.Err(); err != nil {
		return 0, err
	}
	err := a.writePacket(ctx, func() error { return a.transport.SendData(outofproc.NullGUID, p) })
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (a *hvOutOfProcAdapter) SendCommand(pipelineGUID uuid.UUID) error {
	return a.SendCommandContext(a.ctx, pipelineGUID)
}

func (a *hvOutOfProcAdapter) SendCommandContext(ctx context.Context, pipelineGUID uuid.UUID) error {
	return a.writePacket(ctx, func() error { return a.transport.SendCommand(pipelineGUID) })
}

func (a *hvOutOfProcAdapter) SendPipelineData(pipelineGUID uuid.UUID, data []byte) error {
	return a.SendPipelineDataContext(context.Background(), pipelineGUID, data)
}

func (a *hvOutOfProcAdapter) SendPipelineDataContext(ctx context.Context, pipelineGUID uuid.UUID, data []byte) error {
	timer := time.NewTimer(2 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		return ctx.Err()
	case <-a.ctx.Done():
		return a.ctx.Err()
	}
	return a.writePacket(ctx, func() error { return a.transport.SendData(pipelineGUID, data) })
}

// SendPipelineDataBatch sends the slices as separate packets on one connection.
func (a *hvOutOfProcAdapter) SendPipelineDataBatch(pipelineGUID uuid.UUID, dataSlices [][]byte) error {
	return a.SendPipelineDataBatchContext(context.Background(), pipelineGUID, dataSlices)
}

func (a *hvOutOfProcAdapter) SendPipelineDataBatchContext(ctx context.Context, pipelineGUID uuid.UUID, dataSlices [][]byte) error {
	for _, data := range dataSlices {
		if err := a.SendPipelineDataContext(ctx, pipelineGUID, data); err != nil {
			return fmt.Errorf("send pipeline data batch: %w", err)
		}
	}
	return nil
}

// writePacket serializes all OutOfProc writes so each packet owns its socket
// deadline. Waiting behind another packet also respects the caller's context.
func (a *hvOutOfProcAdapter) writePacket(ctx context.Context, send func() error) error {
	ctx, cancel := context.WithTimeout(ctx, a.writeTimeout)
	defer cancel()
	select {
	case a.writeSlot <- struct{}{}:
		defer func() { <-a.writeSlot }()
	case <-ctx.Done():
		return ctx.Err()
	case <-a.readLoopDone:
		return io.ErrClosedPipe
	case <-a.ctx.Done():
		return a.ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := a.ctx.Err(); err != nil {
		return err
	}
	a.readMu.Lock()
	terminal := a.closed || a.readErr != nil
	a.readMu.Unlock()
	if terminal {
		return io.ErrClosedPipe
	}
	deadline, _ := ctx.Deadline()
	if err := a.socket.SetWriteDeadline(deadline); err != nil {
		return err
	}
	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = a.socket.SetWriteDeadline(time.Now())
		close(interrupted)
	})
	defer func() {
		if !stop() {
			<-interrupted
		}
	}()
	if err := send(); err != nil {
		return errors.Join(err, ctx.Err())
	}
	return nil
}

// stopFailedPipeline sends a command-scoped stop after a local failure. The
// original request deadline is already expired in the cancellation case.
func (a *hvOutOfProcAdapter) stopFailedPipeline(ctx context.Context, p *pipeline.Pipeline, active func() bool) error {
	if p.State() != pipeline.StateFailed || a.ctx.Err() != nil || !active() {
		return nil
	}
	select {
	case <-a.readLoopDone:
		return nil
	default:
	}
	if err := p.Wait(); err != nil {
		// The pinned core represents the server's Failed PSRP terminal state
		// with these errors. There is no remote command left to stop then.
		text := err.Error()
		if text == "pipeline failed on server" || strings.HasPrefix(text, "pipeline failed: ") {
			return nil
		}
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), hvStopTimeout)
	defer cancel()
	return a.signalAndWait(ctx, p.ID(), active)
}

func (a *hvOutOfProcAdapter) signalAndWait(ctx context.Context, id uuid.UUID, active func() bool) error {
	ack := make(chan struct{}, 1)
	a.signalMu.Lock()
	if a.signalAcks[id] != nil {
		a.signalMu.Unlock()
		return errors.New("HvSocket stop already pending")
	}
	a.signalAcks[id] = ack
	a.signalMu.Unlock()
	defer func() {
		a.signalMu.Lock()
		delete(a.signalAcks, id)
		a.signalMu.Unlock()
	}()

	var sent bool
	if err := a.writePacket(ctx, func() error {
		// The backend can detach while the stop is queued behind another packet.
		if !active() {
			return nil
		}
		err := a.transport.SendSignal(id)
		sent = err == nil
		return err
	}); err != nil || !sent {
		return err
	}
	select {
	case <-ack:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-a.ctx.Done():
		return a.ctx.Err()
	case <-a.readLoopDone:
		return io.ErrClosedPipe
	}
}

func (a *hvOutOfProcAdapter) Close() error {
	a.closeOnce.Do(func() {
		a.cancel()
		// Closing the underlying connection interrupts blocked packet reads and writes.
		a.closeErr = a.socket.Close()
		<-a.readLoopDone
		a.readMu.Lock()
		a.pending = nil
		a.pendingBytes = 0
		a.readMu.Unlock()
	})
	if errors.Is(a.closeErr, net.ErrClosed) {
		return nil
	}
	return a.closeErr
}
