package hvsock

import (
	"context"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

// Any idle deadline applied to the socket would cancel a real overlapped receive.
type noIdleSocket struct{ net.Conn }

func (noIdleSocket) SetReadDeadline(time.Time) error { panic("unexpected physical read deadline") }

func TestHandshakeConnVersionHandoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer func() { _ = client.Close() }()
		defer func() { _ = server.Close() }()
		wrapped := &handshakeConn{Conn: noIdleSocket{client}}
		done := serveAuth(server, func() error {
			if err := fixtureVersion(server); err != nil {
				return err
			}
			if err := expectBytes(server, []byte(tokenPrefix+brokerToken)); err != nil {
				return err
			}
			return fixtureWrite(server, "PASSnext")
		})
		if err := authenticateTokenContext(t.Context(), wrapped, brokerToken, Options{}); err != nil {
			t.Fatal(err)
		}
		if wrapped.pending != nil {
			t.Fatal("reader retained after handoff")
		}
		if err := expectBytes(client, []byte("next")); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

func TestHandshakeConnJoinOnIdleOrCancel(t *testing.T) {
	for _, cancelRead := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			client, server := net.Pipe()
			defer func() { _ = server.Close() }()
			c := &handshakeConn{Conn: noIdleSocket{client}}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			go func() { _, _ = server.Write([]byte("TOKEN test")) }()
			if err := runAuthExchange(ctx, c, Options{}, func(x authExchange) error {
				reply, err := x.readVariable(maxTokenResponseLen)
				if err != nil || reply != "TOKEN test" || c.pending == nil {
					t.Fatalf("idle read: %v", err)
				}
				if cancelRead {
					cancel()
					synctest.Wait()
				}
				return nil
			}); err != ctx.Err() {
				t.Fatalf("handshake: %v", err)
			}
			_ = c.finish()
			if c.pending != nil {
				t.Fatal("pending read after close")
			}
		})
	}
}
