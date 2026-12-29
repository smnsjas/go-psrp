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
	"strings"
	"testing"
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
			gotToken, err := authenticateBrokerContext(t.Context(), client, brokerDomain, brokerUser, tt.password, tt.config)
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
	if err := authenticateTokenContext(t.Context(), client, token); err != nil {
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
	if _, err := authenticateBrokerContext(ctx, client, "domain", "user", "", ""); !errors.Is(err, context.Canceled) {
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
