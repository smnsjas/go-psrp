package client

import (
	"context"
	"errors"
	"fmt"

	"github.com/smnsjas/go-psrp/winrs"
	"github.com/smnsjas/go-psrp/wsman"
)

// CmdResult holds output and the exit status of a WinRS command.
type CmdResult struct {
	Stdout string
	Stderr string
	// ExitCode is -1 when the server did not supply an exit code.
	ExitCode int
}

// ExecuteCmd runs a command through cmd.exe. If receiving the result fails
// after launch, the returned result includes the output collected so far.
func (c *Client) ExecuteCmd(ctx context.Context, command string) (result *CmdResult, err error) {
	op, client, security, finish, err := c.beginWinRS(ctx)
	if err != nil {
		return nil, err
	}
	defer finish()
	if security != nil {
		security.LogCommand("winrs_execute", OutcomeAttempt, SeverityInfo, nil)
		defer func() {
			outcome, severity := OutcomeSuccess, SeverityInfo
			if err != nil || result == nil || result.ExitCode != 0 {
				outcome, severity = OutcomeFailure, SeverityWarning
			}
			security.LogCommand("winrs_complete", outcome, severity, nil)
		}()
	}

	shell, err := winrs.NewShell(op, client)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, closeWinRSShell(ctx, shell)) }()
	proc, err := shell.Run(op, "cmd.exe", "/c", command)
	if proc == nil {
		return nil, err
	}
	return &CmdResult{
		Stdout:   string(proc.Stdout()),
		Stderr:   string(proc.Stderr()),
		ExitCode: proc.ExitCode(),
	}, err
}

// ConnectWSManOnly marks the WSMan client ready for WinRS commands.
// A PowerShell runspace can be opened later with Connect.
func (c *Client) ConnectWSManOnly(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.enableWinRSLocked(ctx)
}

func (c *Client) enableWinRSLocked(ctx context.Context) error {
	if c.closed {
		return fmt.Errorf("winrs: %w", ErrNotConnected)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.wsman == nil {
		return errors.New("winrs: WSMan transport is required")
	}
	c.winrsReady = true
	return nil
}

func (c *Client) beginWinRS(ctx context.Context) (context.Context, *wsman.Client, *SecurityLogger, func(), error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.enableWinRSLocked(ctx); err != nil {
		return nil, nil, nil, nil, err
	}
	op, finish := c.trackWSManLocked(ctx)
	return op, c.wsman, c.securityLogger, finish, nil
}

func closeWinRSShell(ctx context.Context, shell *winrs.Shell) error {
	cleanup, cancel := cleanupContext(ctx)
	defer cancel()
	return shell.Close(cleanup)
}

// CmdStreamResult exposes the output and completion of a WinRS command.
type CmdStreamResult struct {
	Stdout <-chan []byte
	Stderr <-chan []byte
	Done   <-chan struct{}

	shell      *winrs.Shell
	proc       *winrs.Process
	cancel     context.CancelFunc
	commandErr error
	cleanupErr error
}

// ExitCode returns the command's exit code, or -1 if it is unknown.
func (r *CmdStreamResult) ExitCode() int {
	code, known := r.ExitStatus()
	if !known {
		return -1
	}
	return code
}

// ExitStatus reports whether the server supplied an exit code.
func (r *CmdStreamResult) ExitStatus() (int, bool) {
	if r.proc == nil {
		return 0, false
	}
	return r.proc.ExitStatus()
}

// Wait returns the terminal command and shell cleanup errors. Drain the output
// channels concurrently or cancel the command with Close.
func (r *CmdStreamResult) Wait() error {
	<-r.Done
	return errors.Join(r.commandErr, r.cleanupErr)
}

// Close cancels the command, waits for the worker, and retries failed cleanup.
func (r *CmdStreamResult) Close(ctx context.Context) error {
	if r.cancel == nil {
		return nil
	}
	r.cancel()
	cleanup, cancel := cleanupContext(ctx)
	defer cancel()
	select {
	case <-r.Done:
		if r.cleanupErr != nil {
			return r.shell.Close(cleanup)
		}
		return nil
	case <-cleanup.Done():
		return cleanup.Err()
	}
}

// ExecuteCmdStream starts cmd.exe and streams stdout and stderr. The shell is
// cleaned up when the process finishes, its context is canceled, or Close is called.
func (c *Client) ExecuteCmdStream(ctx context.Context, command string) (*CmdStreamResult, error) {
	op, client, _, finish, err := c.beginWinRS(ctx)
	if err != nil {
		return nil, err
	}
	op, cancel := context.WithCancel(op)
	shell, err := winrs.NewShell(op, client)
	if err != nil {
		cancel()
		finish()
		return nil, err
	}
	proc, err := shell.Start(op, "cmd.exe", "/c", command)
	if err != nil {
		cancel()
		err = errors.Join(err, closeWinRSShell(ctx, shell))
		finish()
		return nil, err
	}

	stdout, stderr := make(chan []byte, 16), make(chan []byte, 16)
	done := make(chan struct{})
	result := &CmdStreamResult{Stdout: stdout, Stderr: stderr, Done: done, shell: shell, proc: proc, cancel: cancel}
	go func() {
		defer finish()
		defer cancel()
		result.commandErr = proc.Stream(op, func(out, errOut []byte) error {
			if err := deliverWinRSChunk(op, stdout, out); err != nil {
				return err
			}
			return deliverWinRSChunk(op, stderr, errOut)
		})
		close(stdout)
		close(stderr)
		result.cleanupErr = closeWinRSShell(ctx, shell)
		close(done)
	}()
	return result, nil
}

func deliverWinRSChunk(ctx context.Context, ch chan<- []byte, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	select {
	case ch <- data:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
