package winrs

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/smnsjas/go-psrp/wsman"
)

// Process represents a command running in a WinRS shell.
type Process struct {
	shell       *Shell
	commandID   string
	stdout      []byte
	stderr      []byte
	exitCode    int
	exitKnown   bool
	done        bool
	err         error
	receiveSlot chan struct{}
	mu          sync.Mutex
}

// Run executes a command and waits for completion.
// The executable is the command to run (e.g., "dir", "ping").
// WinRS receives each argument separately. The caller supplies shell quoting.
func (s *Shell) Run(ctx context.Context, executable string, args ...string) (*Process, error) {
	proc, err := s.Start(ctx, executable, args...)
	if err != nil {
		return nil, err
	}

	return proc, proc.Wait(ctx)
}

// Start executes a command without waiting for completion.
// Use Wait() to block until the process finishes.
func (s *Shell) Start(ctx context.Context, executable string, args ...string) (*Process, error) {
	if err := s.acquire(ctx); err != nil {
		return nil, err
	}
	defer s.release()
	if s.closeRequested {
		return nil, ErrShellClosed
	}

	if strings.TrimSpace(executable) == "" {
		return nil, ErrInvalidExecutable
	}

	returnedID, err := s.startCommand(ctx, executable, args)
	if err != nil {
		return nil, fmt.Errorf("winrs: start command: %w", err)
	}

	if !wsman.ValidCommandID(returnedID) {
		return nil, errors.New("winrs: command response is missing a valid command ID")
	}
	return &Process{shell: s, commandID: returnedID, receiveSlot: make(chan struct{}, 1)}, nil
}

func (s *Shell) startCommand(ctx context.Context, executable string, args []string) (string, error) {
	// A wrapper embedding Client may override Command. Always honor it.
	if transport, ok := s.transport.(*wsman.Client); ok {
		return transport.CommandArgs(ctx, s.epr, executable, args...)
	}
	return s.transport.Command(ctx, s.epr, executable, strings.Join(args, " "))
}

// Wait drains output and releases the completed command. Captured output
// and any exit status remain available on error. Later calls return the
// same terminal result without making another request.
func (p *Process) Wait(ctx context.Context) error {
	return p.collect(ctx, nil)
}

// Stream delivers output chunks to emit until the command terminates. The
// callback must respect ctx. Streamed output is retained only by the receiver.
func (p *Process) Stream(ctx context.Context, emit func(stdout, stderr []byte) error) error {
	if emit == nil {
		return errors.New("winrs: stream output callback is nil")
	}
	return p.collect(ctx, emit)
}

func (p *Process) collect(ctx context.Context, emit func(stdout, stderr []byte) error) error {
	select {
	case p.receiveSlot <- struct{}{}:
		defer func() { <-p.receiveSlot }()
	case <-ctx.Done():
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.done {
			return p.err
		}
		return ctx.Err()
	}
	p.mu.Lock()
	if p.done {
		defer p.mu.Unlock()
		return p.err
	}
	p.mu.Unlock()

	for {
		if err := ctx.Err(); err != nil {
			return p.finish(err)
		}
		done, err := p.receive(ctx, emit)
		if done || err != nil {
			return p.finish(err)
		}
	}
}

// receive processes one poll, including any output returned alongside an error.
func (p *Process) receive(ctx context.Context, emit func(stdout, stderr []byte) error) (bool, error) {
	result, err := p.shell.transport.Receive(ctx, p.shell.epr, p.commandID)
	if err != nil {
		err = fmt.Errorf("winrs: receive output: %w", err)
	}
	if result == nil {
		if err == nil {
			err = errors.New("winrs: receive returned no response")
		}
		return false, err
	}

	done, statusErr := p.recordOutput(result, emit == nil)
	if emit != nil {
		if emitErr := emit(result.Stdout, result.Stderr); emitErr != nil {
			err = errors.Join(err, emitErr)
		}
	}
	if !done {
		return false, err
	}

	// MS-WSMV 3.1.4.14 requires a final signal even when the callback
	// canceled the caller's context while delivering the last output.
	if ctx.Err() != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
	}
	return true, errors.Join(err, statusErr, p.Signal(ctx, wsman.SignalTerminate))
}

func (p *Process) recordOutput(result *wsman.ReceiveResult, capture bool) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if capture {
		p.stdout = append(p.stdout, result.Stdout...)
		p.stderr = append(p.stderr, result.Stderr...)
	}
	if !result.Completed() {
		return false, nil
	}
	p.exitCode, p.exitKnown = result.ExitStatus()
	if !p.exitKnown {
		// Windows can omit ExitCode on an error (MS-WSMV Appendix B, note 7).
		return true, fmt.Errorf("%w: completed command response has no exit status", ErrCommandFailed)
	}
	return true, nil
}

func (p *Process) finish(err error) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.done {
		p.done, p.err = true, err
	}
	return p.err
}

// Send sends data to the process's stdin.
// Returns ErrProcessDone if the process has already completed.
func (p *Process) Send(ctx context.Context, data []byte) error {
	p.mu.Lock()
	if p.done {
		p.mu.Unlock()
		return ErrProcessDone
	}
	p.mu.Unlock()

	if err := p.shell.transport.Send(ctx, p.shell.epr, p.commandID, "stdin", data); err != nil {
		return fmt.Errorf("winrs: send input: %w", err)
	}
	return nil
}

// Signal sends a signal to the process.
// Use wsman.SignalTerminate, wsman.SignalCtrlC, or wsman.SignalCtrlBreak.
func (p *Process) Signal(ctx context.Context, code string) error {
	if err := p.shell.transport.Signal(ctx, p.shell.epr, p.commandID, code); err != nil {
		return fmt.Errorf("winrs: signal: %w", err)
	}
	return nil
}

// CommandID returns the command ID.
func (p *Process) CommandID() string {
	return p.commandID
}

// Done returns true if the process has completed.
func (p *Process) Done() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.done
}

// Stdout returns the captured standard output. Safe to call after Wait() completes.
func (p *Process) Stdout() []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stdout
}

// Stderr returns the captured standard error. Safe to call after Wait() completes.
func (p *Process) Stderr() []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stderr
}

// ExitCode returns the exit code, or -1 if no exit code was received.
func (p *Process) ExitCode() int {
	code, known := p.ExitStatus()
	if !known {
		return -1
	}
	return code
}

// ExitStatus reports the exit code and whether the server supplied it.
// Check the boolean to distinguish a reported -1 from an unknown status.
func (p *Process) ExitStatus() (int, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.exitCode, p.exitKnown
}

// SetResult records a receive result supplied by an external consumer.
// The consumer is responsible for sending the final termination signal.
func (p *Process) SetResult(result *wsman.ReceiveResult) {
	if done, err := p.recordOutput(result, true); done {
		_ = p.finish(err) // Wait returns the stored error.
	}
}
