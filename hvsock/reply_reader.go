package hvsock

import (
	"io"
	"net"
	"os"
	"time"
)

// handshakeConn owns a socket until the broker is closed or the authenticated
// PowerShell stream is handed off. Only the auth goroutine calls Read.
// SetDeadline still sets the hard authentication limit on the real socket.
// A short inter-fragment timeout must not cancel an overlapped WSARecv:
// the same connection is needed for the next step of the exchange.
type handshakeConn struct {
	net.Conn
	readBy  time.Time
	pending chan handshakeRead
}

type handshakeRead struct {
	data []byte
	err  error
}

func (c *handshakeConn) SetReadDeadline(t time.Time) error {
	c.readBy = t
	return nil
}

func (c *handshakeConn) Read(dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	if c.readBy.IsZero() && c.pending == nil {
		return c.Conn.Read(dst)
	}
	if c.pending == nil {
		c.pending = make(chan handshakeRead, 1)
		// Read at most one status word ahead. In particular, a pending
		// version read can become the next PASS, but cannot eat PSRP data.
		go func(conn net.Conn, done chan<- handshakeRead, size int) {
			b := make([]byte, size)
			n, err := conn.Read(b)
			done <- handshakeRead{b[:n], err}
		}(c.Conn, c.pending, min(len(dst), len(ackPass)))
	}
	timer := time.NewTimer(time.Until(c.readBy))
	defer timer.Stop()
	select {
	case result := <-c.pending:
		c.pending = nil
		// A continuation read is reused only for a four-byte status.
		if len(result.data) > len(dst) {
			return 0, io.ErrShortBuffer
		}
		return copy(dst, result.data), result.err
	case <-timer.C:
		return 0, os.ErrDeadlineExceeded
	}
}

// A final unterminated token can leave a receive outstanding. The broker
// socket is disposable. Close it and join the receive before returning.
func (c *handshakeConn) finish() error {
	err := c.Close()
	if c.pending != nil {
		<-c.pending
		c.pending = nil
	}
	return err
}
