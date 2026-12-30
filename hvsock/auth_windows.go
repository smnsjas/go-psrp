//go:build windows

package hvsock

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/google/uuid"
)

// dialServiceWithTimeout connects to a specific HvSocket service with a timeout
func dialServiceWithTimeout(ctx context.Context, vmID, serviceID uuid.UUID, timeout time.Duration) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return DialService(dialCtx, vmID, serviceID)
}

// ConnectAndAuthenticate performs the full two-stage PowerShell Direct connection:
// 1. Connect to broker, exchange credentials, get token
// 2. Connect to PS process, exchange token
// Returns the final connection ready for PSRP protocol.
func ConnectAndAuthenticate(ctx context.Context, vmID uuid.UUID, domain, user, pass, configName string) (net.Conn, error) {
	return ConnectAndAuthenticateWithOptions(ctx, vmID, domain, user, pass, configName, Options{})
}

// ConnectAndAuthenticateWithOptions performs both stages with the supplied
// authentication options. The returned socket has no read or write deadlines.
func ConnectAndAuthenticateWithOptions(ctx context.Context, vmID uuid.UUID, domain, user, pass, configName string, opts Options) (net.Conn, error) {
	if err := opts.Validate(); err != nil {
		return nil, err
	}
	debugf("=== Stage 1: Connecting to Broker ===")

	// Stage 1: Connect to broker service (vmicvmsession)
	brokerConn, err := dialServiceWithTimeout(ctx, vmID, PsrpBrokerServiceID, opts.authTimeout())
	if err != nil {
		return nil, fmt.Errorf("dial broker: %w", err)
	}

	// Authenticate with broker and get token
	broker := &handshakeConn{Conn: brokerConn}
	token, err := authenticateBrokerContext(ctx, broker, domain, user, pass, configName, opts)
	brokerCloseErr := broker.finish()
	if err != nil {
		return nil, errors.Join(fmt.Errorf("broker auth: %w", err), brokerCloseErr)
	}

	if brokerCloseErr != nil {
		return nil, fmt.Errorf("close broker connection: %w", brokerCloseErr)
	}
	debugf("Broker connection closed; received token bytes=%d", len(token))

	if token == "" {
		return nil, fmt.Errorf("no token received from broker (legacy mode not supported)")
	}

	psConn, err := dialPowerShellProcess(ctx, vmID)
	if err != nil {
		return nil, err
	}
	server := &handshakeConn{Conn: psConn}
	if err := authenticateTokenContext(ctx, server, token, opts); err != nil {
		return nil, errors.Join(fmt.Errorf("ps auth: %w", err), server.finish())
	}
	if server.pending != nil {
		return nil, errors.Join(errors.New("unfinished PowerShell authentication read"), server.finish())
	}

	debugf("=== Both stages complete - connection ready for PSRP ===")
	return psConn, nil
}

func dialPowerShellProcess(ctx context.Context, vmID uuid.UUID) (net.Conn, error) {
	// Stage 2: Retry connection to PS process
	// The vmicvmsession service needs to spawn pwsh.exe and it needs to bind to the socket.
	// This can take varying amounts of time depending on VM load.
	debugf("=== Stage 2: Connecting to PowerShell Process ===")

	select {
	case <-time.After(500 * time.Millisecond):
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	const (
		maxRetries   = 10
		initialDelay = 250 * time.Millisecond
		maxDelay     = 3 * time.Second
		dialTimeout  = 5 * time.Second
	)

	var lastErr error
	delay := initialDelay

	for attempt := 1; attempt <= maxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		debugf("Stage 2 attempt %d/%d", attempt, maxRetries)

		psConn, err := dialServiceWithTimeout(ctx, vmID, PsrpServerServiceID, dialTimeout)
		if err == nil {
			debugf("Stage 2 connection succeeded on attempt %d", attempt)
			return psConn, nil
		}

		lastErr = err
		debugf("Stage 2 attempt %d failed: %v", attempt, lastErr)

		if attempt < maxRetries {
			debugf("Waiting %v before retry...", delay)
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return nil, fmt.Errorf("context canceled during connection retry: %w", ctx.Err())
			}

			// Exponential backoff
			delay = time.Duration(float64(delay) * 1.5)
			if delay > maxDelay {
				delay = maxDelay
			}
		}
	}

	return nil, fmt.Errorf("stage 2 failed after %d attempts: %w", maxRetries, lastErr)
}
