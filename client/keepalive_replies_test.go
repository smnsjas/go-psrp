package client

import (
	"context"
	"io"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrpcore/messages"
	"github.com/smnsjas/go-psrpcore/runspace"
)

type keepalivePeer struct {
	*io.PipeReader
	writes    atomic.Int32
	failWrite atomic.Bool
}

func (peer *keepalivePeer) Write(data []byte) (int, error) {
	peer.writes.Add(1)
	if peer.failWrite.Load() {
		return 0, io.ErrClosedPipe
	}
	return len(data), nil
}

type keepaliveSession struct {
	client  *Client
	peer    *keepalivePeer
	replies *io.PipeWriter
	closes  atomic.Int32
}

func openKeepaliveSession(t *testing.T, cfg Config) *keepaliveSession {
	t.Helper()
	reader, writer := io.Pipe()
	peer := &keepalivePeer{PipeReader: reader}
	pool := runspace.New(peer, uuid.New())
	pool.ResumeOpened()
	pool.StartDispatchLoop()
	session, cancel := context.WithCancel(t.Context())
	c := &Client{config: cfg, psrpPool: pool, connected: true, session: session, endSession: cancel}
	s := &keepaliveSession{client: c, peer: peer, replies: writer}
	c.backend = &MockBackend{CloseFunc: func(context.Context) error {
		s.closes.Add(1)
		return reader.Close()
	}}
	c.mu.Lock()
	c.startKeepaliveLocked()
	c.mu.Unlock()
	synctest.Wait()
	t.Cleanup(func() {
		c.stopKeepaliveAndWait()
		cancel()
		_ = writer.Close()
		_ = reader.Close()
	})
	return s
}

func TestKeepaliveUnanswered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := openKeepaliveSession(t, Config{KeepAliveInterval: 15 * time.Second})
		time.Sleep(44 * time.Second)
		synctest.Wait()
		if s.peer.writes.Load() != 2 || s.closes.Load() != 0 || !s.client.IsConnected() {
			t.Fatal("closed before three misses")
		}
		time.Sleep(12 * time.Second)
		synctest.Wait()
		if s.peer.writes.Load() != 3 || s.closes.Load() != 1 || s.client.IsConnected() || s.client.Health() != HealthUnhealthy || s.client.session.Err() == nil {
			t.Fatalf("after three misses: writes %d, closes %d, health %s", s.peer.writes.Load(), s.closes.Load(), s.client.Health())
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if s.peer.writes.Load() != 3 || s.closes.Load() != 1 {
			t.Fatal("continued probing a failed session")
		}
	})
}

func TestKeepaliveWriteFailureLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := openKeepaliveSession(t, Config{KeepAliveInterval: time.Second, KeepAliveFailureLimit: 2})
		s.peer.failWrite.Store(true)
		time.Sleep(time.Second)
		synctest.Wait()
		if s.closes.Load() != 0 || s.peer.writes.Load() != 1 {
			t.Fatal("closed on first write failure")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if s.closes.Load() != 1 || s.peer.writes.Load() != 2 {
			t.Fatal("did not stop after two failed writes")
		}
	})
}

func TestKeepaliveShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := openKeepaliveSession(t, Config{KeepAliveInterval: time.Second, KeepAliveTimeout: time.Hour})
		time.Sleep(3 * time.Second)
		synctest.Wait()
		start := time.Now()
		s.client.stopKeepaliveAndWait()
		if time.Since(start) != 0 || s.closes.Load() != 0 || s.peer.writes.Load() != 1 {
			t.Fatal("stop should cancel one outstanding query immediately without a failure")
		}
	})
}

func TestKeepaliveOldSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := Config{KeepAliveInterval: time.Second, KeepAliveTimeout: time.Second, KeepAliveFailureLimit: 1}
		s := openKeepaliveSession(t, cfg)
		time.Sleep(time.Second)
		synctest.Wait()
		s.client.mu.Lock()
		s.client.psrpPool = runspace.New(s.peer, uuid.New())
		s.client.psrpPool.ResumeOpened()
		s.client.mu.Unlock()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if s.closes.Load() != 0 || !s.client.IsConnected() || s.peer.writes.Load() != 1 {
			t.Fatal("old probe affected a replacement session")
		}
	})
}

func TestKeepaliveDisabledAndLimits(t *testing.T) {
	for _, cfg := range []Config{{KeepAliveTimeout: -1}, {KeepAliveFailureLimit: -1}} {
		if cfg.validateSessionLimits() == nil {
			t.Fatal("accepted negative keepalive setting")
		}
	}
	synctest.Test(t, func(t *testing.T) {
		s := openKeepaliveSession(t, Config{})
		time.Sleep(time.Hour)
		synctest.Wait()
		if s.peer.writes.Load() != 0 || s.closes.Load() != 0 {
			t.Fatal("keepalive must remain opt-in")
		}
	})
}

func TestKeepaliveBusyReplyResetsFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := openKeepaliveSession(t, Config{KeepAliveInterval: 15 * time.Second})
		time.Sleep(31 * time.Second)
		synctest.Wait()
		if s.peer.writes.Load() != 2 {
			t.Fatalf("got %d probes", s.peer.writes.Load())
		}
		data := "<Obj RefId=\"0\"><MS><I64 N=\"ci\">2</I64><I64 N=\"SetMinMaxRunspacesResponse\">0</I64></MS></Obj>"
		reply := psrpRecord(t, s.client.psrpPool.ID(), uuid.Nil, messages.MessageTypeRunspaceAvailability, data)
		if _, err := s.replies.Write(reply); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		time.Sleep(40 * time.Second)
		synctest.Wait()
		if s.peer.writes.Load() != 4 || s.closes.Load() != 0 {
			t.Fatal("a valid zero-count reply did not reset failures")
		}
		time.Sleep(15 * time.Second)
		synctest.Wait()
		if s.closes.Load() != 1 || s.peer.writes.Load() != 5 {
			t.Fatal("missed replies after recovery did not close the session")
		}
	})
}
