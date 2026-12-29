package hvsock

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

const (
	brokerPassword       = "password-canary"
	brokerDomain         = "domain-canary"
	brokerUser           = "username-canary"
	brokerToken          = "broker-token-canary"
	brokerRequestsConfig = "CONF"
)

type brokerReply struct {
	name, password, config, credentialStatus string
	wantError                                string
}

func TestVariableReplyDelayedFragment(t *testing.T) {
	for _, tc := range []struct {
		name, prefix string
		delay        time.Duration
		opts         Options
	}{
		{"version", versionPrefix + "1", 80 * time.Millisecond, Options{}},
		{"token", tokenPrefix + "first", 80 * time.Millisecond, Options{}},
		{"extended idle", tokenPrefix + "first", time.Second, Options{ReplyIdleTimeout: 2 * time.Second}},
		{"strict mode waits for terminator", tokenPrefix + "first", time.Second, Options{RequireReplyTerminator: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, server := authPipe(t)
				done := serveAuth(server, func() error {
					if err := fixtureWrite(server, tc.prefix); err != nil {
						return err
					}
					time.Sleep(tc.delay)
					return fixtureWrite(server, "2\x00")
				})
				start := time.Now()
				err := runAuthExchange(t.Context(), client, tc.opts, func(exchange authExchange) error {
					reply, err := exchange.readVariable(16)
					if err == nil && reply != tc.prefix+"2" {
						t.Errorf("incomplete reply %q", reply)
					}
					return err
				})
				if err := errors.Join(err, <-done); err != nil {
					t.Fatal(err)
				}
				if elapsed := time.Since(start); elapsed != tc.delay {
					t.Fatalf("terminated reply took %v, want %v", elapsed, tc.delay)
				}
			})
		})
	}
}

func TestVariableReplyWithoutTerminator(t *testing.T) {
	for _, tc := range []struct {
		name         string
		opts         Options
		caller, want time.Duration
		legacy       bool
	}{
		{"default idle", Options{}, time.Minute, 250 * time.Millisecond, true},
		{"configured idle", Options{ReplyIdleTimeout: time.Second}, time.Minute, time.Second, true},
		{"strict mode rejects missing terminator", Options{RequireReplyTerminator: true}, time.Minute, 10 * time.Second, false},
		{"auth deadline", Options{AuthTimeout: 100 * time.Millisecond}, time.Minute, 100 * time.Millisecond, false},
		{"caller deadline", Options{}, 100 * time.Millisecond, 100 * time.Millisecond, false},
		{"equal deadlines", Options{AuthTimeout: time.Second, ReplyIdleTimeout: time.Second}, time.Minute, time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, server := authPipe(t)
				done := make(chan error, 1)
				go func() { done <- fixtureWrite(server, clientVersion) }()
				ctx, cancel := context.WithTimeout(t.Context(), tc.caller)
				defer cancel()
				start := time.Now()
				var reply string
				err := runAuthExchange(ctx, client, tc.opts, func(exchange authExchange) error {
					var err error
					reply, err = exchange.readVariable(16)
					return err
				})
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				if elapsed := time.Since(start); elapsed != tc.want {
					t.Fatalf("read waited %v, want %v", elapsed, tc.want)
				}
				if tc.legacy {
					if err != nil || reply != clientVersion {
						t.Fatalf("expected legacy version, got %q, %v", reply, err)
					}
				} else if reply != "" || (!errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, context.DeadlineExceeded)) {
					t.Fatalf("expected timeout without a reply, got %q, %v", reply, err)
				}
			})
		})
	}
}

func TestVariableReplySizeLimit(t *testing.T) {
	for _, suffix := range []string{"\x00", "x"} {
		client, server := authPipe(t)
		payload := strings.Repeat("a", maxTokenResponseLen)
		done := serveAuth(server, func() error { return fixtureWrite(server, payload+suffix) })
		err := runAuthExchange(t.Context(), client, Options{}, func(exchange authExchange) error {
			reply, err := exchange.readVariable(maxTokenResponseLen)
			if suffix == "\x00" && reply != payload {
				t.Errorf("received %d bytes at size limit", len(reply))
			}
			return err
		})
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if suffix == "\x00" && err != nil {
			t.Fatal(err)
		}
		if suffix == "x" && (err == nil || !strings.Contains(err.Error(), "exceeds")) {
			t.Fatalf("oversized reply returned %v", err)
		}
	}
}

func TestAuthTimeoutBoundsStatusRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, _ := authPipe(t)
		start := time.Now()
		opts := Options{AuthTimeout: time.Minute}
		err := runAuthExchange(t.Context(), client, opts, func(exchange authExchange) error {
			_, err := exchange.readStatus()
			return err
		})
		if elapsed := time.Since(start); !errors.Is(err, os.ErrDeadlineExceeded) || elapsed != opts.AuthTimeout {
			t.Fatalf("status read returned %v after %v", err, elapsed)
		}
	})
}

func TestOptionsValidate(t *testing.T) {
	for _, opts := range []Options{
		{AuthTimeout: -1}, {ReplyIdleTimeout: -1}, {ReadIdleTimeout: -1}, {WriteTimeout: -1},
		{RequireReplyTerminator: true, ReplyIdleTimeout: time.Second},
	} {
		if err := opts.Validate(); err == nil {
			t.Errorf("accepted invalid options %+v", opts)
		}
	}
}

func TestBrokerExchangeWithSplitReplies(t *testing.T) {
	for _, tt := range []brokerReply{
		{name: "named configuration", password: brokerPassword, config: "config-canary", credentialStatus: brokerRequestsConfig},
		{name: "default configuration", credentialStatus: brokerRequestsConfig},
		{name: "legacy response", credentialStatus: ackPass},
		{name: "rejected password", password: brokerPassword, credentialStatus: ackFail, wantError: "invalid credentials"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client, server := authPipe(t)
			serverDone := serveAuth(server, func() error {
				return fixtureBrokerExchange(server, tt)
			})

			var logs bytes.Buffer
			previous, output := Verbose, log.Writer()
			Verbose = true
			log.SetOutput(&logs)
			t.Cleanup(func() {
				Verbose = previous
				log.SetOutput(output)
			})
			gotToken, err := authenticateBrokerContext(t.Context(), client, brokerDomain, brokerUser, tt.password, tt.config, Options{})
			if tt.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantError) {
					t.Fatalf("unexpected authentication result: %v", err)
				}
			} else if err != nil || (tt.credentialStatus == brokerRequestsConfig && gotToken != brokerToken) {
				t.Fatalf("broker handshake failed: %v", err)
			}
			if err := <-serverDone; err != nil {
				t.Fatal(err)
			}
			for _, canary := range []string{brokerDomain, brokerUser, tt.password, tt.config, brokerToken} {
				if canary == "" {
					continue
				}
				if strings.Contains(logs.String(), canary) || strings.Contains(logs.String(), hex.EncodeToString([]byte(canary))) {
					t.Fatal("authentication material reached broker logs")
				}
			}
		})
	}
}

func fixtureBrokerExchange(server net.Conn, reply brokerReply) error {
	if err := fixtureVersion(server); err != nil {
		return err
	}
	for _, field := range []string{brokerDomain, brokerUser} {
		if err := expectBytes(server, encodeUTF16LE(field)); err != nil {
			return err
		}
		if err := fixtureWrite(server, "PA", "SS"); err != nil {
			return err
		}
	}
	if err := fixtureOptional(server, "EMPTYPW", "NONEMPTYPW", reply.password); err != nil {
		return err
	}
	if err := fixtureWrite(server, reply.credentialStatus[:2], reply.credentialStatus[2:]); err != nil {
		return err
	}
	if reply.credentialStatus != brokerRequestsConfig {
		return expectBytes(server, []byte(reply.credentialStatus))
	}
	if err := fixtureOptional(server, "EMPTYCF", "NONEMPTYCF", reply.config); err != nil {
		return err
	}
	if err := fixtureWrite(server, "TO", "KEN ", brokerToken[:8], brokerToken[8:]); err != nil {
		return err
	}
	return expectBytes(server, []byte(ackPass))
}

func TestServerAuthenticationPreservesCoalescedPSRP(t *testing.T) {
	const token = "token-fixture"
	const payload = "<Data>after authentication</Data>"
	client, server := authPipe(t)
	serverDone := serveAuth(server, func() error {
		if err := fixtureVersion(server); err != nil {
			return err
		}
		if err := expectBytes(server, []byte(tokenPrefix+token)); err != nil {
			return err
		}
		return fixtureWrite(server, "PA", "SS"+payload)
	})
	if err := authenticateTokenContext(t.Context(), client, token, Options{}); err != nil {
		t.Fatal(err)
	}
	if err := expectBytes(client, []byte(payload)); err != nil {
		t.Fatal(err)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func TestBrokerAuthenticationCancellation(t *testing.T) {
	client, server := authPipe(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	serverDone := serveAuth(server, func() error {
		err := expectBytes(server, []byte(versionRequest))
		cancel()
		return err
	})
	if err := AuthenticateContext(ctx, client, "domain", "user", "", "", Options{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("broker handshake returned %v", err)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func authPipe(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	if err := server.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return client, server
}

func serveAuth(server net.Conn, fixture func() error) <-chan error {
	done := make(chan error, 1)
	go func() {
		defer func() { _ = server.Close() }()
		done <- fixture()
	}()
	return done
}

func fixtureVersion(server net.Conn) error {
	if err := expectBytes(server, []byte(versionRequest)); err != nil {
		return err
	}
	if err := fixtureWrite(server, "VER", "SION_2"); err != nil {
		return err
	}
	if err := expectBytes(server, []byte(clientVersion)); err != nil {
		return err
	}
	return fixtureWrite(server, "PA", "SS")
}

func fixtureOptional(server net.Conn, empty, nonempty, value string) error {
	if value == "" {
		return expectBytes(server, []byte(empty))
	}
	if err := expectBytes(server, []byte(nonempty)); err != nil {
		return err
	}
	if err := fixtureWrite(server, "PA", "SS"); err != nil {
		return err
	}
	return expectBytes(server, encodeUTF16LE(value))
}

func fixtureWrite(conn net.Conn, replies ...string) error {
	for _, reply := range replies {
		if _, err := io.WriteString(conn, reply); err != nil {
			return err
		}
	}
	return nil
}

func expectBytes(r io.Reader, expected []byte) error {
	data := make([]byte, len(expected))
	if _, err := io.ReadFull(r, data); err != nil {
		return err
	}
	if !bytes.Equal(data, expected) {
		return fmt.Errorf("unexpected %d-byte authentication field", len(expected))
	}
	return nil
}
