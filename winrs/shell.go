package winrs

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/smnsjas/go-psrp/wsman"
)

// shellConfig holds the configuration for a Shell.
type shellConfig struct {
	workingDir  string
	environment map[string]string
	idleTimeout time.Duration
	codepage    int
	noProfile   bool
}

// Option configures a Shell.
type Option func(*shellConfig)

// WithWorkingDirectory sets the shell's initial working directory.
func WithWorkingDirectory(dir string) Option {
	return func(c *shellConfig) { c.workingDir = dir }
}

// WithEnvironment sets environment variables for the shell.
func WithEnvironment(env map[string]string) Option {
	return func(c *shellConfig) { c.environment = env }
}

// WithIdleTimeout sets the shell idle timeout, rounded up to milliseconds.
// If the shell is idle for this duration, the server may close it.
func WithIdleTimeout(d time.Duration) Option {
	return func(c *shellConfig) { c.idleTimeout = d }
}

// WithCodepage sets the console codepage.
// Common values: 437 (OEM/DOS), 65001 (UTF-8).
func WithCodepage(cp int) Option {
	return func(c *shellConfig) { c.codepage = cp }
}

// WithNoProfile prevents loading the user profile on shell creation.
func WithNoProfile() Option {
	return func(c *shellConfig) { c.noProfile = true }
}

// Shell represents a WinRS cmd.exe shell session.
type Shell struct {
	transport      Transport
	epr            *wsman.EndpointReference
	gate           chan struct{}
	closeRequested bool
	deleted        bool
}

// NewShell creates a new WinRS shell on the remote system.
func NewShell(ctx context.Context, transport Transport, opts ...Option) (*Shell, error) {
	if transport == nil {
		return nil, fmt.Errorf("winrs: transport is nil")
	}

	cfg := shellConfig{
		idleTimeout: 30 * time.Minute,
	}
	for _, opt := range opts {
		opt(&cfg)
	}

	options := map[string]string{
		"ResourceURI": wsman.ResourceURIWinRS,
	}

	if cfg.noProfile {
		options["WINRS_NOPROFILE"] = "TRUE"
	}
	if cfg.codepage > 0 {
		options["WINRS_CODEPAGE"] = fmt.Sprintf("%d", cfg.codepage)
	}
	if cfg.idleTimeout > 0 {
		options["IdleTimeout"] = formatDuration(cfg.idleTimeout)
	}

	var epr *wsman.EndpointReference
	var err error
	if creator, ok := transport.(interface {
		CreateWinRSShell(context.Context, map[string]string, string, map[string]string) (*wsman.EndpointReference, error)
	}); ok {
		epr, err = creator.CreateWinRSShell(ctx, options, cfg.workingDir, cfg.environment)
	} else if cfg.workingDir != "" || len(cfg.environment) != 0 {
		return nil, errors.New("winrs: transport does not support shell working directory and environment")
	} else {
		epr, err = transport.Create(ctx, options, "")
	}
	if err != nil {
		return nil, fmt.Errorf("winrs: create shell: %w", err)
	}
	if epr == nil {
		return nil, errors.New("winrs: create shell returned no endpoint")
	}
	shell := &Shell{transport: transport, epr: epr, gate: make(chan struct{}, 1)}
	if shell.ID() == "" {
		return nil, errors.New("winrs: create shell returned no shell ID")
	}
	return shell, nil
}

// ID returns the shell ID.
func (s *Shell) ID() string {
	for _, sel := range s.epr.Selectors {
		if strings.EqualFold(sel.Name, "ShellId") {
			return strings.TrimSpace(sel.Value)
		}
	}
	return ""
}

// EPR returns the shell's endpoint reference for low-level operations.
func (s *Shell) EPR() *wsman.EndpointReference {
	return s.epr
}

// Close terminates the shell. A failed delete can be retried by calling Close again.
func (s *Shell) Close(ctx context.Context) error {
	if err := s.acquire(ctx); err != nil {
		return err
	}
	defer s.release()
	if s.deleted {
		return nil
	}
	s.closeRequested = true
	if err := s.transport.Delete(ctx, s.epr); err != nil {
		var fault *wsman.Fault
		if !errors.As(err, &fault) || !fault.IsShellNotFound() {
			return fmt.Errorf("winrs: close shell: %w", err)
		}
	}
	s.deleted = true
	return nil
}

func (s *Shell) acquire(ctx context.Context) error {
	select {
	case s.gate <- struct{}{}:
		if err := ctx.Err(); err != nil {
			s.release()
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Shell) release() { <-s.gate }

// IdleTimeOut is an XML duration with millisecond precision (MS-WSMV Shell).
func formatDuration(d time.Duration) string {
	ms := d / time.Millisecond
	if d%time.Millisecond != 0 {
		ms++
	}
	if ms%1000 == 0 {
		return fmt.Sprintf("PT%dS", ms/1000)
	}
	return fmt.Sprintf("PT%d.%03dS", ms/1000, ms%1000)
}
