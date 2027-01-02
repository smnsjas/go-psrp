package client

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrp/powershell"
	"github.com/smnsjas/go-psrp/wsman"
	"github.com/smnsjas/go-psrpcore/fragments"
	"github.com/smnsjas/go-psrpcore/host"
	"github.com/smnsjas/go-psrpcore/messages"
	"github.com/smnsjas/go-psrpcore/pipeline"
	"github.com/smnsjas/go-psrpcore/runspace"
)

func psrpRecord(t *testing.T, pool, id uuid.UUID, kind messages.MessageType, data string) []byte {
	t.Helper()
	msg := messages.Message{Destination: messages.DestinationClient, Type: kind, RunspaceID: pool, PipelineID: id, Data: []byte(data)}
	b, err := msg.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return makeFragment(b)
}

func wireHandshake(t *testing.T, pool uuid.UUID) string {
	capability := psrpRecord(t, uuid.Nil, uuid.Nil, messages.MessageTypeSessionCapability, `<Obj RefId="0"><MS><Version N="protocolversion">2.3</Version></MS></Obj>`)
	ready := psrpRecord(t, pool, uuid.Nil, messages.MessageTypeRunspacePoolInitData, `<Obj RefId="0"><MS><I32 N="MinRunspaces">1</I32><I32 N="MaxRunspaces">1</I32></MS></Obj>`)
	return base64.StdEncoding.EncodeToString(append(capability, ready...))
}

const (
	wsmanSendReply          = `<SendResponse xmlns="` + wsman.NsShell + `"/>`
	wsmanSignalReply        = `<SignalResponse xmlns="` + wsman.NsShell + `"/>`
	wsmanDeleteReply        = wsman.ActionDeleteResponse
	wsmanDisconnectReply    = wsman.ActionDisconnectResponse
	asyncResourceURI        = "http://schemas.microsoft.com/powershell/CustomEndpoint"
	asyncServerCommand      = "urn:winrm:server-command"
	asyncRecoveredOutput    = "recovered"
	wsmanCommandIDAttribute = "CommandId="
	wsmanTestEnvelopeLimit  = 512000
	wsmanTestPayloadLength  = 400000
)

var (
	wsmanTestArguments = regexp.MustCompile(`<rsp:Arguments>([^<]+)</rsp:Arguments>`)
	wsmanTestStreams   = regexp.MustCompile(`<rsp:Stream [^>]+>([^<]+)</rsp:Stream>`)
)

func wireConnectReply(t *testing.T, poolID uuid.UUID) string {
	t.Helper()
	return fmt.Sprintf(`<ConnectResponse xmlns="%s"><connectResponseXml xmlns="http://schemas.microsoft.com/powershell">%s</connectResponseXml></ConnectResponse>`, wsman.NsShell, wireHandshake(t, poolID))
}

func wireReceiveReply(commandID string, data []byte) string {
	var target string
	if commandID != "" {
		target = ` CommandId="` + commandID + `"`
	}
	return fmt.Sprintf(`<ReceiveResponse xmlns="%s"><Stream Name="stdout"%s>%s</Stream></ReceiveResponse>`, wsman.NsShell, target, base64.StdEncoding.EncodeToString(data))
}

func wirePoolReceiveReply(t *testing.T, poolID uuid.UUID) string {
	t.Helper()
	return wireReceiveReply("", psrpRecord(t, poolID, uuid.Nil, messages.MessageTypeApplicationPrivate, "<S>opaque</S>"))
}

func wireCommandReply(serverCommandID string) string {
	return fmt.Sprintf(`<CommandResponse xmlns="%s"><CommandId>%s</CommandId></CommandResponse>`, wsman.NsShell, serverCommandID)
}

type asyncWSManFixture struct {
	t                                        *testing.T
	restore                                  bool
	prompt                                   string
	replied                                  chan struct{}
	poolID, pipelineID                       uuid.UUID
	shell                                    string
	commandObjects, inputObjects             []uint64
	signals, receives, connects, attachments atomic.Int32
}

func (f *asyncWSManFixture) handle(ctx context.Context, body string) (string, error) {
	if len(body) > wsmanTestEnvelopeLimit || !strings.Contains(body, asyncResourceURI) {
		f.t.Errorf("bad request size or resource URI, size=%d", len(body))
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	switch {
	case strings.Contains(body, wsman.ActionConnect):
		return f.connect(body), nil
	case strings.Contains(body, wsman.ActionCommand):
		return f.command(body), nil
	case strings.Contains(body, wsman.ActionSend):
		f.send(body)
		return wsmanSendReply, nil
	case strings.Contains(body, wsman.ActionReceive):
		return f.receive(ctx, body)
	case strings.Contains(body, wsman.ActionSignal):
		f.signals.Add(1)
		if !strings.Contains(body, asyncServerCommand) {
			f.t.Error("Signal used wrong server command ID")
		}
		return wsmanSignalReply, nil
	case strings.Contains(body, wsman.ActionDisconnect):
		return wsmanDisconnectReply, nil
	default:
		return "", errors.New("unexpected WSMan action")
	}
}

// Inspect the actual WSMan envelope and its embedded PSRP messages.
func checkHandshake(t *testing.T, body string, create bool) string {
	t.Helper()
	var req struct {
		Option struct {
			Name     string `xml:"Name,attr"`
			Required bool   `xml:"MustComply,attr"`
			Value    string `xml:",chardata"`
		} `xml:"Header>OptionSet>Option"`
		Shell struct {
			ID     string `xml:"ShellId,attr"`
			Input  string `xml:"InputStreams"`
			Output string `xml:"OutputStreams"`
			Data   string `xml:"creationXml"`
		} `xml:"Body>Shell"`
		Connect string `xml:"Body>Connect>connectXml"`
	}
	if err := xml.Unmarshal([]byte(body), &req); err != nil {
		t.Fatal(err)
	}
	name, version, data := "ProtocolVersion", "2.2", req.Connect
	second := messages.MessageTypeConnectRunspacePool
	if create {
		name, version, data = "protocolversion", "2.3", req.Shell.Data
		second = messages.MessageTypeInitRunspacePool
		if err := uuid.Validate(req.Shell.ID); err != nil || req.Shell.Input != "stdin pr" || req.Shell.Output != "stdout" {
			t.Error("invalid PowerShell shell identity or streams")
		}
	}
	if !req.Option.Required || req.Option.Name != name || req.Option.Value != version {
		t.Errorf("unexpected handshake option %+v", req.Option)
	}
	checkHandshakeMessages(t, data, second)
	return req.Shell.ID
}

func checkHandshakeMessages(t *testing.T, data string, second messages.MessageType) {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		t.Fatal(err)
	}
	reader := bytes.NewReader(raw)
	for _, want := range []messages.MessageType{messages.MessageTypeSessionCapability, second} {
		part, err := fragments.Read(reader)
		if err != nil {
			t.Fatal(err)
		}
		msg, err := messages.Decode(part.Data)
		part.Release()
		if err != nil || msg.Type != want || msg.Destination != 2 {
			t.Fatalf("expected server message %#x, decode error %v", want, err)
		}
	}
	if reader.Len() != 0 {
		t.Error("unexpected additional handshake data")
	}
}

func TestWSManCreateHandshake(t *testing.T) {
	var ids []string
	c := fixtureWSMan(t, func(_ context.Context, body string) (string, error) {
		ids = append(ids, checkHandshake(t, body, true))
		return "", errors.New("end fixture after Create")
	})
	for range 2 {
		wire := powershell.NewWSManTransport(c.wsman, nil, "")
		backend := powershell.NewWSManBackend(c.wsman, wire)
		if err := backend.Init(t.Context(), runspace.New(wire, uuid.New())); err == nil {
			t.Fatal("expected Create failure")
		}
	}
	if len(ids) != 2 || ids[0] == ids[1] {
		t.Fatalf("expected two different shell IDs, got %v", ids)
	}
}

func (f *asyncWSManFixture) connect(body string) string {
	if strings.Contains(body, `CommandId="`+asyncServerCommand+`"`) {
		f.attachments.Add(1)
		return fmt.Sprintf(`<ConnectResponse xmlns="%s"/>`, wsman.NsShell)
	}
	f.connects.Add(1)
	checkHandshake(f.t, body, false)
	return wireConnectReply(f.t, f.poolID)
}

func decodeWireFragment(t *testing.T, encoded string) *fragments.Fragment {
	t.Helper()
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	fragment, err := fragments.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != fragments.HeaderSize+len(fragment.Data) || len(fragment.Data) > 32768 {
		t.Fatalf("invalid fragment size %d", len(data))
	}
	return fragment
}

func (f *asyncWSManFixture) command(body string) string {
	match := wsmanTestArguments.FindStringSubmatch(body)
	if len(match) != 2 {
		f.t.Fatal("missing Command payload")
	}
	fragment := decodeWireFragment(f.t, match[1])
	defer fragment.Release()
	if !fragment.Start || fragment.End || fragment.FragmentID != 0 {
		f.t.Fatal("expected first fragment only in Command")
	}
	msg, err := messages.Decode(fragment.Data)
	if err != nil {
		f.t.Fatal(err)
	}
	f.pipelineID = msg.PipelineID
	f.commandObjects = append(f.commandObjects, fragment.ObjectID)
	return wireCommandReply(asyncServerCommand)
}

func (f *asyncWSManFixture) send(body string) {
	if !strings.Contains(body, asyncServerCommand) {
		f.t.Error("Send used wrong command ID")
	}
	if strings.Contains(body, `Name="pr"`) {
		select {
		case f.replied <- struct{}{}:
		default:
			f.t.Error("unexpected host reply")
		}
		return
	}
	for _, match := range wsmanTestStreams.FindAllStringSubmatch(body, -1) {
		fragment := decodeWireFragment(f.t, match[1])
		if fragment.ObjectID == f.commandObjects[0] {
			if fragment.FragmentID != uint64(len(f.commandObjects)) {
				f.t.Error("out-of-order continuation")
			}
			f.commandObjects = append(f.commandObjects, fragment.ObjectID)
		} else {
			f.inputObjects = append(f.inputObjects, fragment.ObjectID)
		}
		fragment.Release()
	}
}

func (f *asyncWSManFixture) receive(ctx context.Context, body string) (string, error) {
	if !strings.Contains(body, wsmanCommandIDAttribute) {
		return wirePoolReceiveReply(f.t, f.poolID), nil
	}
	if !strings.Contains(body, asyncServerCommand) {
		f.t.Error("Receive used wrong server command ID")
	}
	poll := f.receives.Add(1)
	if f.restore && poll == 1 {
		return "", errors.New("first receive interrupted")
	}
	if poll == 1 || (f.restore && poll == 2) {
		return f.prompt, nil
	}
	select {
	case <-f.replied:
	case <-ctx.Done():
		return "", ctx.Err()
	}
	output := psrpRecord(f.t, f.poolID, f.pipelineID, messages.MessageTypePipelineOutput, "<S>"+asyncRecoveredOutput+"</S>")
	end := psrpRecord(f.t, f.poolID, f.pipelineID, messages.MessageTypePipelineState, "<I32>4</I32>")
	return wireReceiveReply(asyncServerCommand, append(output, end...)), nil
}

func (f *asyncWSManFixture) client() *Client {
	f.t.Helper()
	c := fixtureWSMan(f.t, f.handle)
	c.config.ResourceURI = asyncResourceURI
	return c
}

func (f *asyncWSManFixture) restoreSession(c *Client, pipelineID string) *Client {
	t := f.t
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.json")
	if err := c.SaveState(path); err != nil {
		t.Fatal(err)
	}
	if err := c.Disconnect(t.Context()); err != nil {
		t.Fatal(err)
	}
	if c.State() != runspace.StateDisconnected || c.IsConnected() || c.PendingPipelineCount() != 1 {
		t.Fatal("disconnect did not detach the pool while preserving job metadata")
	}
	if err := c.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.signals.Load() != 0 || c.State() != runspace.StateClosed {
		t.Fatal("detaching must close only local state and preserve the command")
	}
	c = f.client()
	saved, err := LoadState(path)
	if err != nil || saved.CommandIDs[pipelineID] != asyncServerCommand || fmt.Sprint(saved.MessageID) != fmt.Sprint(f.inputObjects[0]) {
		t.Fatalf("state=%v err=%v", saved, err)
	}
	if err := c.ReconnectSession(t.Context(), saved); err != nil {
		t.Fatal(err)
	}
	return c
}

func (f *asyncWSManFixture) recoverPipeline(c *Client, id string) {
	t := f.t
	t.Helper()
	expired, expire := context.WithCancel(t.Context())
	expire()
	if _, err := c.RecoverPipelineOutput(expired, f.shell, id); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled recovery: %v", err)
	}
	wantReceives := int32(2)
	if f.restore {
		wantReceives++
		if _, err := c.RecoverPipelineOutput(t.Context(), f.shell, id); !errors.Is(err, ErrOutcomeUnknown) {
			t.Fatalf("interrupted first poll: %v", err)
		}
		if c.PendingPipelineCount() != 1 || f.signals.Load() != 0 {
			t.Fatal("interrupted poll terminated or forgot the job")
		}
	}
	call, err := host.EncodeRemoteHostCall(&host.RemoteHostCall{CallID: 1, MethodID: host.MethodIDReadLine})
	if err != nil {
		t.Fatal(err)
	}
	f.prompt = wireReceiveReply(asyncServerCommand, psrpRecord(t, f.poolID, f.pipelineID, messages.MessageTypePipelineHostCall, string(call)))
	f.replied = make(chan struct{}, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	result, err := c.RecoverPipelineOutput(ctx, f.shell, strings.ToUpper(id))
	if err != nil || len(result.Output) != 1 || result.Output[0] != asyncRecoveredOutput {
		t.Fatalf("result=%v err=%v", result, err)
	}
	if _, err := c.RecoverPipelineOutput(t.Context(), f.shell, id); err == nil {
		t.Fatal("job recovered twice")
	}
	if f.signals.Load() != 1 || f.receives.Load() != wantReceives || c.PendingPipelineCount() != 0 || len(c.psrpPool.GetActivePipelineIDs()) != 0 {
		t.Fatal("unbalanced job cleanup")
	}
}

func TestAsyncWSManIdentityAndWireLimits(t *testing.T) {
	for _, restore := range []bool{false, true} {
		t.Run(fmt.Sprintf("restore=%v", restore), func(t *testing.T) {
			fixture := &asyncWSManFixture{t: t, restore: restore, poolID: uuid.New(), shell: uuid.NewString()}
			c := fixture.client()
			state := &SessionState{PoolID: fixture.poolID.String(), ShellID: fixture.shell, Endpoint: c.endpoint, ResourceURI: asyncResourceURI, Transport: TransportNameWSMan}
			reconnectWithSetupContext(t, c, state)
			id, err := c.ExecuteAsync(t.Context(), strings.Repeat("x", wsmanTestPayloadLength))
			if err != nil {
				t.Fatal(err)
			}
			commands, inputs := fixture.commandObjects, fixture.inputObjects
			if id != fixture.pipelineID.String() || len(commands) < 12 || len(inputs) != 1 || inputs[0] <= commands[0] {
				t.Fatalf("ID=%s, command=%v, input=%v", id, commands, inputs)
			}
			wantAttachments := int32(0)
			if restore {
				c = fixture.restoreSession(c, id)
				wantAttachments = 1
			}
			fixture.recoverPipeline(c, id)
			if err := c.psrpPool.SendMessage(t.Context(), messages.NewPipelineHostResponse(fixture.poolID, fixture.pipelineID, nil)); err == nil {
				t.Error("completed pipeline still accepts host replies")
			}
			if (restore && fixture.connects.Load() != 2) || fixture.attachments.Load() != wantAttachments {
				t.Fatalf("connects=%d, attachments=%d", fixture.connects.Load(), fixture.attachments.Load())
			}
			if err := c.CloseWithStrategy(t.Context(), CloseStrategyForce); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func reconnectWithSetupContext(t *testing.T, c *Client, state *SessionState) {
	t.Helper()
	setup, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := c.ReconnectSession(setup, state); err != nil {
		t.Fatal(err)
	}
}

func TestFailedRestorePreservesShell(t *testing.T) {
	const (
		failedRead = "failed receive"
		canceled   = "canceled during receive"
		closed     = "closed before publish"
	)
	for _, stage := range []string{failedRead, canceled, closed} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			shell, id := uuid.NewString(), uuid.New()
			disconnects := 0
			var c *Client
			c = fixtureWSMan(t, func(op context.Context, body string) (string, error) {
				switch {
				case strings.Contains(body, wsman.ActionConnect):
					return wireConnectReply(t, id), nil
				case strings.Contains(body, wsman.ActionReceive):
					switch stage {
					case failedRead:
						return "", io.ErrUnexpectedEOF
					case canceled:
						cancel()
					case closed:
						// Model Close marking the client closed before publishSession.
						c.mu.Lock()
						c.closed = true
						c.mu.Unlock()
					}
					return wirePoolReceiveReply(t, id), nil
				case strings.Contains(body, wsman.ActionDisconnect):
					disconnects++
					if !strings.Contains(body, shell) || op.Err() != nil {
						t.Error("invalid rollback request")
					}
					return wsmanDisconnectReply, nil
				default:
					t.Error("unexpected action during reattach")
					return "", errors.New("unexpected WSMan action")
				}
			})
			if err := c.SetPoolID(id.String()); err != nil {
				t.Fatal(err)
			}
			if err := c.Reconnect(ctx, shell); err == nil || c.IsConnected() {
				t.Fatal("failed reattach published a session")
			}
			if err := c.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			if disconnects != 1 {
				t.Fatalf("got %d disconnects, want one", disconnects)
			}
		})
	}
}

func TestHandshakeRollbackAndLogPrivacy(t *testing.T) {
	const marker = "SYNTHETIC_PRIVATE_CONTENT"
	for _, tc := range []struct {
		name    string
		handler func(io.Writer) slog.Handler
	}{
		{name: "text", handler: func(w io.Writer) slog.Handler { return slog.NewTextHandler(w, nil) }},
		{name: "json", handler: func(w io.Writer) slog.Handler { return slog.NewJSONHandler(w, nil) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var deletes int
			c := fixtureWSMan(t, func(ctx context.Context, body string) (string, error) {
				switch {
				case strings.Contains(body, wsman.ActionCreate):
					return wireShellCreated(uuid.NewString()), nil
				case strings.Contains(body, wsman.ActionReceive):
					return "", errors.New(marker)
				case strings.Contains(body, wsman.ActionDelete):
					deletes++
					return wsmanDeleteReply, ctx.Err()
				}
				return "", errors.New("unexpected request")
			})
			var logs bytes.Buffer
			logger := slog.New(tc.handler(&logs))
			c.SetSlogLogger(logger)
			if err := c.Connect(t.Context()); err == nil || c.IsConnected() {
				t.Fatal("incomplete handshake succeeded")
			}
			if err := c.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			if deletes != 1 {
				t.Fatalf("deleted %d shells", deletes)
			}
			audit := NewSecurityLogger(logger, "user", "host")
			audit.LogCommand("test", OutcomeFailure, SeverityError, map[string]any{"error": marker, "script": marker, "bytes": map[string]string{"token": marker}})
			if text := logs.String(); strings.Contains(text, marker) || strings.Contains(text, SubtypeConnEstablished) || !strings.Contains(text, SubtypeConnFailed) {
				t.Fatalf("incorrect security log: %s", text)
			}
		})
	}
}

func TestCloseCancelsUnpublishedSetup(t *testing.T) {
	started := make(chan struct{})
	b := &MockBackend{InitFunc: func(ctx context.Context, _ *runspace.Pool) error { close(started); <-ctx.Done(); return ctx.Err() }}
	c := &Client{config: DefaultConfig(), backendFactory: func() (powershell.RunspaceBackend, error) { return b, nil }}
	done := make(chan error, 1)
	go func() { done <- c.Connect(t.Context()) }()
	<-started
	if err := c.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) || !b.Closed || c.IsConnected() {
			t.Fatalf("partial setup survived Close: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked connection")
	}
}

func TestFailedReceiveDoesNotReplayWithoutOptIn(t *testing.T) {
	for _, tc := range []struct {
		attempts   int
		breaker    bool
		wantStarts int
	}{{0, false, 1}, {1, false, 1}, {3, false, 3}, {2, true, 1}} {
		var starts, cleanups atomic.Int32
		b := &MockBackend{PrepareFunc: func(context.Context, *pipeline.Pipeline, string) (io.Reader, func(), error) {
			starts.Add(1)
			return strings.NewReader(""), func() { cleanups.Add(1) }, nil
		}}
		c := &Client{connected: true, config: DefaultConfig(), backend: b, semaphore: newPoolSemaphore(1, 0, 0), psrpPool: runspace.New(&DummyReadWriter{}, uuid.New())}
		c.psrpPool.ResumeOpened()
		c.config.Reconnect.Enabled = true
		if tc.attempts != 0 {
			c.config.Retry = &RetryPolicy{Enabled: tc.attempts > 1, MaxAttempts: tc.attempts, InitialDelay: time.Millisecond, MaxDelay: time.Millisecond}
		}
		if tc.breaker {
			c.circuitBreaker = NewCircuitBreaker(&CircuitBreakerPolicy{Enabled: true, FailureThreshold: 1})
		}
		result, err := c.Execute(t.Context(), "example")
		if tc.breaker && (!errors.Is(err, ErrCircuitOpen) || result == nil) {
			t.Fatalf("blocked retry lost its error or partial result: %v, %v", result, err)
		}
		if !errors.Is(err, ErrOutcomeUnknown) || !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("lost indeterminate status: %v", err)
		}
		if int(starts.Load()) != tc.wantStarts || cleanups.Load() != starts.Load() {
			t.Fatalf("starts=%d cleanups=%d", starts.Load(), cleanups.Load())
		}
	}
}

func TestConcurrentReceiveAndMalformedRecord(t *testing.T) {
	c := &Client{config: DefaultConfig()}
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			id := uuid.New()
			pool := runspace.New(&DummyReadWriter{}, uuid.New())
			pool.ResumeOpened()
			pl := pipeline.NewWithID(pool, pool.ID(), id)
			if err := pool.AdoptPipeline(pl); err != nil {
				t.Error(err)
				return
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			output := psrpRecord(t, pool.ID(), id, messages.MessageTypePipelineOutput, fmt.Sprintf("<I32>%d</I32>", i))
			fragmenter := fragments.NewFragmenter(42)
			pieces, err := fragmenter.Fragment(output[fragments.HeaderSize:])
			if err != nil {
				t.Error(err)
				return
			}
			var data []byte
			for _, piece := range pieces {
				encoded, err := piece.Encode()
				if err != nil {
					t.Error(err)
					return
				}
				data = append(data, encoded...)
			}
			data = append(data, psrpRecord(t, pool.ID(), id, messages.MessageTypeErrorRecord, "<bad")...)
			data = append(data, psrpRecord(t, pool.ID(), id, messages.MessageTypePipelineState, "<I32>4</I32>")...)
			join := c.receive(ctx, bytes.NewReader(data), pl, pool)
			sr := c.watchPipeline(ctx, pl, func() { cancel(); join() })
			result, err := c.collect(sr)
			if !errors.Is(err, ErrMalformedOutput) || !result.HadErrors || len(result.Output) != 1 || fmt.Sprint(result.Output[0]) != fmt.Sprint(i) {
				t.Errorf("pipeline %d: result=%v err=%v", i, result, err)
			}
		})
	}
	wg.Wait()
}

type streamWSManFixture struct {
	t                        *testing.T
	poolID                   uuid.UUID
	started                  chan struct{}
	failInput                bool
	commands, signals, sends atomic.Int32
}

func (f *streamWSManFixture) handle(ctx context.Context, body string) (string, error) {
	const serverCommandID = "server-id"
	switch {
	case strings.Contains(body, wsman.ActionConnect):
		return wireConnectReply(f.t, f.poolID), nil
	case strings.Contains(body, wsman.ActionReceive):
		if !strings.Contains(body, wsmanCommandIDAttribute) {
			return wirePoolReceiveReply(f.t, f.poolID), nil
		}
		close(f.started)
		<-ctx.Done()
		return "", ctx.Err()
	case strings.Contains(body, wsman.ActionCommand):
		f.commands.Add(1)
		return wireCommandReply(serverCommandID), nil
	case strings.Contains(body, wsman.ActionSend):
		f.sends.Add(1)
		if f.failInput {
			return "", errors.New("input rejected")
		}
		if !strings.Contains(body, `CommandId="`+serverCommandID+`"`) || len(body) > wsmanTestEnvelopeLimit || ctx.Err() != nil {
			f.t.Errorf("invalid input request, bytes=%d, err=%v", len(body), ctx.Err())
		}
		return wsmanSendReply, nil
	case strings.Contains(body, wsman.ActionSignal):
		f.signals.Add(1)
		return wsmanSignalReply, nil
	default:
		f.t.Error("unexpected WSMan request")
		return "", errors.New("unexpected request")
	}
}

func (f *streamWSManFixture) sendInputAndStop(ctx context.Context, c *Client, force bool) {
	t := f.t
	t.Helper()
	sr, err := c.ExecuteStreamWithInput(ctx, "$input")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-f.started:
	case <-ctx.Done():
		t.Fatal("no command receive")
	}
	if err := sr.SendInput(ctx, "first"); err != nil {
		t.Fatal(err)
	}
	if err := sr.SendInputBatch(ctx, []any{strings.Repeat("x", wsmanTestPayloadLength), "last"}); err != nil {
		t.Fatal(err)
	}
	if err := sr.CloseInput(ctx); err != nil || f.sends.Load() < 4 {
		t.Fatalf("input not split into bounded sends: count=%d, err=%v", f.sends.Load(), err)
	}
	if force {
		if err := c.CloseWithStrategy(ctx, CloseStrategyForce); err != nil {
			t.Fatal(err)
		}
	} else {
		sr.Cancel()
	}
	if err := sr.Wait(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Wait: %v", err)
	}
}

const soapFaultReply = `<s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code>
	<s:Reason><s:Text xml:lang="en-US">test fault</s:Text></s:Reason></s:Fault>`

type faultPeer struct {
	streamWSManFixture
	action  string
	shell   uuid.UUID
	deletes atomic.Int32
}

func (f *faultPeer) respond(ctx context.Context, body string) (string, error) {
	switch {
	case strings.Contains(body, wsman.ActionDelete):
		if !strings.Contains(body, f.shell.String()) {
			f.t.Error("deleted the wrong shell")
		}
		f.deletes.Add(1)
		return wsmanDeleteReply, nil
	case strings.Contains(body, wsman.ActionSignal):
		if !strings.Contains(body, `CommandId="server-id"`) {
			f.t.Error("signal targeted the wrong command")
		}
		if f.action != wsman.ActionDisconnect && f.signals.Load() == 0 && !strings.Contains(body, "powershell/signal/crtl_c") {
			f.t.Error("command fault did not signal a PowerShell stop")
		}
	case strings.Contains(body, f.action):
		if f.action != wsman.ActionReceive || strings.Contains(body, wsmanCommandIDAttribute) {
			return soapFaultReply, nil
		}
	}
	return f.handle(ctx, body)
}

func TestWSManFaultScope(t *testing.T) {
	for _, action := range []string{wsman.ActionDisconnect, wsman.ActionSend, wsman.ActionReceive} {
		t.Run(filepath.Base(action), func(t *testing.T) {
			f := &faultPeer{action: action, shell: uuid.New()}
			f.t, f.poolID, f.started = t, uuid.New(), make(chan struct{})
			c := fixtureWSMan(t, f.respond)
			attachStreamFixture(t, c, f.poolID, f.shell)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			sr, err := c.ExecuteStreamWithInput(ctx, "example")
			if err != nil {
				t.Fatal(err)
			}
			wantSignals := int32(2)
			switch action {
			case wsman.ActionSend:
				if err := sr.SendInput(ctx, 1); !wsman.IsFault(err) {
					t.Fatalf("lost input fault: %v", err)
				}
			case wsman.ActionDisconnect:
				wantSignals = 1
				f.disconnect(ctx, c)
			}
			if err := sr.Wait(); !wsman.IsFault(err) || sr.pipeline.State() != pipeline.StateFailed || f.signals.Load() != wantSignals {
				t.Fatalf("pipeline state=%v, signals=%d, err=%v", sr.pipeline.State(), f.signals.Load(), err)
			}
			if action != wsman.ActionDisconnect && (!c.IsConnected() || f.deletes.Load() != 0) {
				t.Fatal("command fault retired the pool")
			}
		})
	}
}

func TestHostReplyFaultStopsOnce(t *testing.T) {
	f := &faultPeer{action: wsman.ActionSend, shell: uuid.New()}
	f.t, f.poolID, f.started = t, uuid.New(), make(chan struct{})
	call, err := host.EncodeRemoteHostCall(&host.RemoteHostCall{CallID: 1, MethodID: host.MethodIDGetName})
	if err != nil {
		t.Fatal(err)
	}
	prompt := make(chan string, 1)
	c := fixtureWSMan(t, func(ctx context.Context, body string) (string, error) {
		switch {
		case strings.Contains(body, wsman.ActionReceive) && strings.Contains(body, wsmanCommandIDAttribute):
			select {
			case reply := <-prompt:
				return reply, nil
			case <-ctx.Done():
				return "", ctx.Err()
			}
		case strings.Contains(body, wsman.ActionSend):
			if !strings.Contains(body, `Name="pr"`) {
				t.Error("host response sent on wrong stream")
			}
			f.sends.Add(1)
		}
		return f.respond(ctx, body)
	})
	attachStreamFixture(t, c, f.poolID, f.shell)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	sr, err := c.ExecuteStreamWithInput(ctx, "example")
	if err != nil {
		t.Fatal(err)
	}
	prompt <- wireReceiveReply("server-id", psrpRecord(t, f.poolID, sr.pipeline.ID(), messages.MessageTypePipelineHostCall, string(call)))
	// Core requests one stop and the transport releases the command once.
	if err := sr.Wait(); !wsman.IsFault(err) || f.sends.Load() != 1 || f.signals.Load() != 2 || !c.IsConnected() {
		t.Fatalf("sends=%d, signals=%d, err=%v", f.sends.Load(), f.signals.Load(), err)
	}
}

func (f *faultPeer) disconnect(ctx context.Context, c *Client) {
	f.t.Helper()
	select {
	case <-f.started:
	case <-ctx.Done():
		f.t.Fatal(ctx.Err())
	}
	if err := c.Disconnect(ctx); !wsman.IsFault(err) {
		f.t.Fatalf("lost disconnect fault: %v", err)
	}
	if c.IsConnected() || c.State() != runspace.StateBroken || f.deletes.Load() != 1 {
		f.t.Fatalf("pool fault: state=%v, deletes=%d", c.State(), f.deletes.Load())
	}
}

func attachStreamFixture(t *testing.T, c *Client, pool, shell uuid.UUID) {
	t.Helper()
	state := &SessionState{PoolID: pool.String(), ShellID: shell.String(), Endpoint: c.endpoint, ResourceURI: c.buildResourceURI(), Transport: TransportNameWSMan}
	reconnectWithSetupContext(t, c, state)
	t.Cleanup(func() { _ = c.CloseWithStrategy(context.Background(), CloseStrategyForce) })
}

func TestMalformedDisconnectDoesNotDeleteShell(t *testing.T) {
	for _, reply := range []string{
		"<s:Fault/>",
		"<s:Fault><Code><Value>Receiver</Value></Code></s:Fault>",
		"<s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code></s:Fault>",
		strings.Replace(soapFaultReply, "s:Receiver", " ", 1),
		strings.Replace(soapFaultReply, "s:Receiver", "s:Unknown", 1),
		strings.Replace(soapFaultReply, "s:Reason", "Reason", 2),
	} {
		f := &streamWSManFixture{t: t, poolID: uuid.New()}
		c := fixtureWSMan(t, func(ctx context.Context, body string) (string, error) {
			if strings.Contains(body, wsman.ActionDisconnect) {
				return reply, nil
			}
			if strings.Contains(body, wsman.ActionDelete) {
				t.Fatal("deleted shell after malformed disconnect")
			}
			return f.handle(ctx, body)
		})
		attachStreamFixture(t, c, f.poolID, uuid.New())
		if err := c.Disconnect(t.Context()); err == nil || wsman.IsFault(err) || !c.IsConnected() {
			t.Fatalf("unsafe handling of malformed fault: %v", err)
		}
	}
}

func TestStreamWSManStop(t *testing.T) {
	f := &streamWSManFixture{t: t, poolID: uuid.New(), started: make(chan struct{})}
	var signals []string
	c := fixtureWSMan(t, func(ctx context.Context, body string) (string, error) {
		if strings.Contains(body, wsman.ActionSignal) {
			signals = append(signals, body)
		}
		return f.handle(ctx, body)
	})
	state := &SessionState{PoolID: f.poolID.String(), ShellID: uuid.NewString(), Endpoint: c.endpoint, ResourceURI: c.buildResourceURI(), Transport: TransportNameWSMan}
	reconnectWithSetupContext(t, c, state)
	defer func() { _ = c.CloseWithStrategy(t.Context(), CloseStrategyForce) }()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	sr, err := c.ExecuteStream(ctx, "example")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-f.started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := sr.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if err := sr.Wait(); err != nil {
		t.Fatal(err)
	}
	if len(signals) != 2 {
		t.Fatalf("got %d signals, want stop followed by release", len(signals))
	}
	for i, code := range []string{"powershell/signal/crtl_c", wsman.SignalTerminate} {
		if !strings.Contains(signals[i], `CommandId="server-id"`) || !strings.Contains(signals[i], code) {
			t.Errorf("signal %d did not target the server command with %q", i, code)
		}
	}
}

func TestStreamWSManInputAndShutdown(t *testing.T) {
	for _, tc := range []struct {
		name             string
		failInput, force bool
		wantSignals      int32
	}{
		{name: "cancel", wantSignals: 1},
		{name: "force", force: true},
		{name: "fail input", failInput: true, wantSignals: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := &streamWSManFixture{t: t, poolID: uuid.New(), started: make(chan struct{}), failInput: tc.failInput}
			c := fixtureWSMan(t, fixture.handle)
			state := &SessionState{PoolID: fixture.poolID.String(), ShellID: uuid.NewString(), Endpoint: c.endpoint, ResourceURI: c.buildResourceURI(), Transport: TransportNameWSMan}
			reconnectWithSetupContext(t, c, state)
			defer func() { _ = c.CloseWithStrategy(t.Context(), CloseStrategyForce) }()

			ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
			defer stop()
			if tc.failInput {
				if _, err := c.ExecuteStream(ctx, "1"); !errors.Is(err, ErrOutcomeUnknown) {
					t.Fatalf("CloseInput failure: %v", err)
				}
			} else {
				fixture.sendInputAndStop(ctx, c, tc.force)
			}
			if active, _, _ := c.semaphore.Stats(); active != 0 || fixture.commands.Load() != 1 || fixture.signals.Load() != tc.wantSignals {
				t.Fatalf("active=%d commands=%d signals=%d", active, fixture.commands.Load(), fixture.signals.Load())
			}
		})
	}
}

func TestSerializedEnvelopeLimit(t *testing.T) {
	c := fixtureWSMan(t, func(context.Context, string) (string, error) {
		t.Fatal("oversized body reached the transport")
		return "", errors.New("unexpected request")
	})
	epr := &wsman.EndpointReference{ResourceURI: wsman.ResourceURIPowerShell}
	// The base64 text fits, but the complete SOAP envelope does not.
	err := c.wsman.Send(t.Context(), epr, "command", "stdin", make([]byte, 383999))
	if err == nil || !strings.Contains(err.Error(), "exceeds 512000") {
		t.Fatalf("unexpected size result: %v", err)
	}
}

func TestOpenTimeoutAppliesToHandshake(t *testing.T) {
	b := &MockBackend{InitFunc: func(ctx context.Context, _ *runspace.Pool) error {
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("missing handshake deadline")
		}
		<-ctx.Done()
		return ctx.Err()
	}}
	c := &Client{config: Config{RunspaceOpenTimeout: 10 * time.Millisecond}, backendFactory: func() (powershell.RunspaceBackend, error) { return b, nil }}
	if err := c.Connect(t.Context()); !errors.Is(err, context.DeadlineExceeded) || c.IsConnected() || !b.Closed {
		t.Fatalf("handshake not rolled back: %v", err)
	}
}
