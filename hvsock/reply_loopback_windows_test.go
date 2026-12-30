//go:build windows && integration

package hvsock

import (
	"context"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
)

// TestHandshakeLoopback exercises the Windows overlapped receive path that
// net.Pipe cannot model. No guest or PowerShell credentials are needed.
func TestHandshakeLoopback(t *testing.T) {
	addr := &winio.HvsockAddr{
		VMID:      winio.HvsockGUIDLoopback(),
		ServiceID: winio.VsockServiceID(rand.Uint32()),
	}
	l, err := winio.ListenHvsock(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	deadline := time.Now().Add(5 * time.Second)
	ctx, cancel := context.WithDeadline(t.Context(), deadline)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- func() error {
			server, err := l.Accept()
			if err != nil {
				return err
			}
			defer server.Close()
			if err := server.SetDeadline(deadline); err != nil {
				return err
			}
			if err := fixtureVersion(server); err != nil {
				return err
			}
			if err := expectBytes(server, []byte(tokenPrefix+brokerToken)); err != nil {
				return err
			}
			return fixtureWrite(server, "PASSnext")
		}()
	}()
	raw, err := winio.Dial(ctx, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	wire := &handshakeConn{Conn: raw}
	if err := authenticateTokenContext(ctx, wire, brokerToken, Options{}); err != nil {
		t.Fatal(err)
	}
	if err := raw.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := expectBytes(raw, []byte("next")); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
