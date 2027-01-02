package client

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrp/wsman"
	"github.com/smnsjas/go-psrpcore/messages"
	"github.com/smnsjas/go-psrpcore/runspace"
)

// Keep the two HTTP endpoints independent so a misplaced Receive cannot
// accidentally consume a command response and still make the test pass.
type poolPeer struct {
	streamWSManFixture
	shell        string
	polls        chan string
	replies      chan string
	deleted      atomic.Int32
	disconnected atomic.Int32
	detach       func(context.Context) (string, error)
}

func newPoolPeer(t *testing.T) *poolPeer {
	return &poolPeer{
		streamWSManFixture: streamWSManFixture{t: t, poolID: uuid.New(), started: make(chan struct{})},
		shell:              uuid.NewString(), polls: make(chan string, 1), replies: make(chan string, 1),
	}
}

func (p *poolPeer) control(ctx context.Context, body string) (string, error) {
	switch {
	case strings.Contains(body, wsman.ActionCreate):
		return wireShellCreated(p.shell), nil
	case strings.Contains(body, wsman.ActionDisconnect):
		p.disconnected.Add(1)
		if p.detach != nil {
			return p.detach(ctx)
		}
		return wsmanDisconnectReply, nil
	case strings.Contains(body, wsman.ActionDelete):
		p.deleted.Add(1)
		return wsmanDeleteReply, nil
	case strings.Contains(body, wsman.ActionReceive) && !strings.Contains(body, wsmanCommandIDAttribute):
		if strings.Contains(body, p.shell) {
			capability := psrpRecord(p.t, uuid.Nil, uuid.Nil, messages.MessageTypeSessionCapability, `<Obj RefId="0"><MS><Version N="protocolversion">2.3</Version></MS></Obj>`)
			opened := psrpRecord(p.t, p.poolID, uuid.Nil, messages.MessageTypeRunspacePoolState, "<I32>2</I32>")
			return wireReceiveReply("", append(capability, opened...)), nil
		}
	}
	return p.handle(ctx, body)
}

func (p *poolPeer) receive(ctx context.Context, body string) (string, error) {
	if !strings.Contains(body, wsman.ActionReceive) || strings.Contains(body, wsmanCommandIDAttribute) || !strings.Contains(strings.ToLower(body), strings.ToLower(p.shell)) {
		p.t.Error("misrouted shell poll")
		return "", errors.New("wrong request")
	}
	select {
	case p.polls <- body:
	case <-ctx.Done():
		return "", ctx.Err()
	}
	select {
	case reply := <-p.replies:
		return reply, nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (p *poolPeer) open(t *testing.T, restore bool) *Client {
	t.Helper()
	control := p.control
	if restore {
		control = func(ctx context.Context, body string) (string, error) {
			if strings.Contains(body, wsman.ActionReceive) && !strings.Contains(body, wsmanCommandIDAttribute) {
				return wirePoolReceiveReply(t, p.poolID), nil
			}
			return p.control(ctx, body)
		}
	}
	c := fixtureWSMan(t, control)
	c.poolID = p.poolID
	c.poolReader = fixtureWSMan(t, p.receive).wsman
	c.SetSessionID("uuid:" + uuid.NewString())
	t.Cleanup(func() { _ = c.CloseWithStrategy(context.Background(), CloseStrategyForce) })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var err error
	if restore {
		err = c.Reconnect(ctx, p.shell)
	} else {
		err = c.Connect(ctx)
	}
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (p *poolPeer) poll(t *testing.T, c *Client) {
	t.Helper()
	select {
	case body := <-p.polls:
		if !strings.Contains(body, c.wsman.SessionID()) {
			t.Error("shell poll lost WSMan session identity")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("missing independent shell poll")
	}
}

func TestIndependentPoolReceive(t *testing.T) {
	const restore = "restore"
	for _, mode := range []string{"create", restore} {
		t.Run(mode, func(t *testing.T) {
			p := newPoolPeer(t)
			c := p.open(t, mode == restore)
			p.poll(t, c)
			events, err := c.UserEvents()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			sr := p.start(t, c, ctx)
			if err := sr.SendInput(ctx, "value"); err != nil {
				t.Fatal(err)
			}
			p.replies <- wireReceiveReply("", psrpRecord(t, p.poolID, uuid.Nil, messages.MessageTypeUserEvent, "<S>notice</S>"))
			select {
			case msg := <-events:
				if msg == nil || string(msg.Data) != "<S>notice</S>" {
					t.Fatal("missing event")
				}
			case <-ctx.Done():
				t.Fatal("event blocked by command")
			}
			p.poll(t, c)
			if err := c.Disconnect(ctx); err != nil {
				t.Fatal(err)
			}
			if err := sr.Wait(); !errors.Is(err, context.Canceled) {
				t.Errorf("wait = %v", err)
			}
			if _, ok := <-events; ok {
				t.Error("old subscription still open")
			}
			if err := c.Close(ctx); err != nil || p.deleted.Load() != 0 || p.signals.Load() != 0 {
				t.Errorf("lost detached command: %v", err)
			}
		})
	}
}

func (p *poolPeer) start(t *testing.T, c *Client, ctx context.Context) *StreamResult {
	t.Helper()
	sr, err := c.ExecuteStreamWithInput(ctx, "example")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.started:
		return sr
	case <-ctx.Done():
		t.Fatal("command blocked by idle pool poll")
	}
	return nil
}

func TestIdlePoolFault(t *testing.T) {
	p := newPoolPeer(t)
	c := p.open(t, true)
	p.poll(t, c)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	sr := p.start(t, c, ctx)
	p.replies <- soapFaultReply
	select {
	case <-c.receiverDone:
	case <-ctx.Done():
		t.Fatal("receiver did not clean up")
	}
	if err := sr.Wait(); !wsman.IsFault(err) || c.State() != runspace.StateBroken || c.IsConnected() || p.signals.Load() != 1 || p.deleted.Load() != 1 {
		t.Fatalf("command err=%v state=%s signals=%d deletes=%d", err, c.State(), p.signals.Load(), p.deleted.Load())
	}
	if err := c.Close(ctx); err != nil || p.deleted.Load() != 1 {
		t.Errorf("duplicate close: %v", err)
	}
}

func TestPoolReceiveDuringDetach(t *testing.T) {
	for _, ack := range []bool{true, false} {
		p := newPoolPeer(t)
		p.detach = func(context.Context) (string, error) {
			p.replies <- soapFaultReply
			if !ack {
				return "", errors.New("disconnect interrupted")
			}
			return wsmanDisconnectReply, nil
		}
		c := p.open(t, true)
		p.poll(t, c)
		done := c.receiverDone
		if err := c.Disconnect(t.Context()); (err == nil) != ack {
			t.Fatal(err)
		}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("reader did not stop")
		}
		if ack && (c.State() != runspace.StateDisconnected || p.deleted.Load() != 0) {
			t.Fatal("late fault deleted a detached shell")
		}
		if !ack && (c.State() != runspace.StateBroken || p.deleted.Load() != 1) {
			t.Fatal("active shell fault ignored")
		}
	}
}

func TestRemotePoolDisconnect(t *testing.T) {
	p := newPoolPeer(t)
	c := p.open(t, false)
	p.poll(t, c)
	p.replies <- wireReceiveReply("", psrpRecord(t, p.poolID, uuid.Nil, messages.MessageTypeRunspacePoolState, "<I32>9</I32>"))
	select {
	case <-c.receiverDone:
	case <-time.After(3 * time.Second):
		t.Fatal("remote disconnect not observed")
	}
	if c.State() != runspace.StateDisconnected || c.IsConnected() {
		t.Fatal("pool still open")
	}
	if err := c.Close(t.Context()); err != nil || p.deleted.Load() != 0 {
		t.Fatalf("remote disconnect not preserved: %v", err)
	}
}

func TestPoolReceiverShutdown(t *testing.T) {
	for _, strategy := range []CloseStrategy{CloseStrategyGraceful, CloseStrategyForce} {
		p := newPoolPeer(t)
		c := p.open(t, false)
		p.poll(t, c)
		done := c.receiverDone
		if err := c.CloseWithStrategy(t.Context(), strategy); err != nil {
			t.Fatal(err)
		}
		select {
		case <-done:
		default:
			t.Error("closed authentication before joining the reader")
		}
		want := int32(1)
		if strategy == CloseStrategyForce {
			want = 0
		}
		if p.deleted.Load() != want || c.State() != runspace.StateClosed {
			t.Errorf("deletes=%d state=%v", p.deleted.Load(), c.State())
		}
	}
}

func TestPoolReceiverClosingTimeout(t *testing.T) {
	p := newPoolPeer(t)
	c := p.open(t, true)
	p.poll(t, c)
	p.replies <- wireReceiveReply("", psrpRecord(t, p.poolID, uuid.Nil, messages.MessageTypeRunspacePoolState, "<I32>4</I32>"))
	p.poll(t, c)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := c.stopPoolReceiver(ctx); !errors.Is(err, context.Canceled) || c.receiverDone != nil || c.State() != runspace.StateBroken {
		t.Fatalf("abandoned closing pool: state=%v err=%v", c.State(), err)
	}
}

func TestPoolReceiverSessionIdentity(t *testing.T) {
	for _, kind := range []AuthType{AuthBasic, AuthNTLM} {
		cfg := requestTestConfig()
		cfg.AuthType = kind
		c, err := New("https://example.org", cfg)
		if err != nil {
			t.Fatal(err)
		}
		if c.poolReader == nil || c.poolReader == c.wsman || c.poolReader.SessionID() != c.wsman.SessionID() {
			t.Fatal("expected two readers with a shared session ID")
		}
		id := "uuid:" + uuid.NewString()
		c.SetSessionID(id)
		if c.poolReader.SessionID() != id || c.wsman.SessionID() != id {
			t.Error("session rotation missed a connection")
		}
		if err := c.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
}
