package client

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/smnsjas/go-psrp/winrs"
	"github.com/smnsjas/go-psrp/wsman"
	"github.com/smnsjas/go-psrp/wsman/transport"
)

const (
	winrsCommandID      = "22222222-2222-2222-2222-222222222222"
	winrsExpectedOutput = "out"
	winrsStdout         = `<rsp:Stream Name="stdout" CommandId="` + winrsCommandID + `">b3V0</rsp:Stream>`
	winrsFixtureOutput  = `<rsp:ReceiveResponse>` + winrsStdout + `</rsp:ReceiveResponse>`
)

func newWinRSFixture(t *testing.T, receive func(http.ResponseWriter, *http.Request) string) (*Client, *atomic.Int32) {
	t.Helper()
	var deletes atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Action string `xml:"Header>Action"`
		}
		if err := xml.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode SOAP request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var body string
		switch request.Action {
		case wsman.ActionCreate:
			body = `<ResourceCreated><ReferenceParameters><SelectorSet><Selector Name="ShellId">shell</Selector>` +
				`</SelectorSet></ReferenceParameters></ResourceCreated>`
		case wsman.ActionCommand:
			body = `<rsp:CommandResponse><rsp:CommandId>` + winrsCommandID + `</rsp:CommandId>` +
				`</rsp:CommandResponse>`
		case wsman.ActionReceive:
			body = receive(w, r)
			if body == "" {
				return
			}
		case wsman.ActionSignal:
			body = `<rsp:SignalResponse/>`
		case wsman.ActionDelete:
			deletes.Add(1)
			body = `<DeleteResponse />`
		default:
			t.Errorf("unexpected WSMan request: %s", request.Action)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:rsp="`+
			wsman.NsShell+`"><s:Body>`+body+`</s:Body></s:Envelope>`)
	})
	tr := transport.NewHTTPTransport()
	tr.Client().Transport = &MockHTTPTransport{RoundTripFunc: func(req *http.Request) (*http.Response, error) {
		if err := req.Context().Err(); err != nil {
			return nil, err
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		return recorder.Result(), nil
	}}
	client := &Client{wsman: wsman.NewClient("http://winrs.example/wsman", tr)}
	t.Cleanup(func() { _ = client.Close(context.Background()) })
	return client, &deletes
}

func TestWinRSBackpressureCancelsAndJoins(t *testing.T) {
	const (
		streamClose  = "stream close"
		callerCancel = "caller cancel"
		clientClose  = "client close"
	)
	for _, method := range []string{streamClose, callerCancel, clientClose} {
		t.Run(method, func(t *testing.T) {
			var reads atomic.Int32
			full := make(chan struct{})
			client, deletes := newWinRSFixture(t, func(http.ResponseWriter, *http.Request) string {
				if reads.Add(1) == 17 {
					close(full)
				}
				return winrsFixtureOutput
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			stream, err := client.ExecuteCmdStream(ctx, "test")
			if err != nil {
				t.Fatal(err)
			}
			awaitWinRSWorker(t, full, "command failed to produce enough chunks to fill the channel")
			switch method {
			case streamClose:
				if err := stream.Close(ctx); err != nil {
					t.Fatal(err)
				}
			case callerCancel:
				cancel()
			case clientClose:
				if err := client.Close(ctx); err != nil {
					t.Fatal(err)
				}
			}
			awaitWinRSWorker(t, stream.Done, "cancellation did not join worker with full output")
			if err := stream.Wait(); !errors.Is(err, context.Canceled) || stream.ExitCode() != -1 || deletes.Load() != 1 {
				t.Fatalf("terminal error=%v, exit=%d, deletes=%d", err, stream.ExitCode(), deletes.Load())
			}
		})
	}
}

func awaitWinRSWorker(t *testing.T, done <-chan struct{}, timeoutMessage string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal(timeoutMessage)
	}
}

func TestWinRSKeepsValidPartialOutputOnCorruptReceive(t *testing.T) {
	for _, streamed := range []bool{false, true} {
		t.Run(fmt.Sprintf("stream=%v", streamed), func(t *testing.T) {
			client, deletes := newWinRSFixture(t, func(http.ResponseWriter, *http.Request) string {
				return `<rsp:ReceiveResponse>` + winrsStdout +
					`<rsp:Stream Name="stderr" CommandId="` + winrsCommandID + `">!</rsp:Stream></rsp:ReceiveResponse>`
			})
			var stdout string
			var err error
			if streamed {
				stream, startErr := client.ExecuteCmdStream(t.Context(), "test")
				if startErr != nil {
					t.Fatal(startErr)
				}
				for data := range stream.Stdout {
					stdout += string(data)
				}
				err = stream.Wait()
			} else {
				var result *CmdResult
				result, err = client.ExecuteCmd(t.Context(), "test")
				if result != nil {
					stdout = result.Stdout
				}
			}
			var corrupt *wsman.StreamDecodeError
			if stdout != winrsExpectedOutput || !errors.As(err, &corrupt) || deletes.Load() != 1 {
				t.Fatalf("partial stdout=%q, error=%v, deletes=%d", stdout, err, deletes.Load())
			}
		})
	}
}

func TestWinRSNoExitCode(t *testing.T) {
	client, deletes := newWinRSFixture(t, func(http.ResponseWriter, *http.Request) string {
		return `<rsp:ReceiveResponse>` + winrsStdout + `<rsp:CommandState CommandId="` + winrsCommandID +
			`" State="` + wsman.NsShell + `/CommandState/Done"/></rsp:ReceiveResponse>`
	})
	result, err := client.ExecuteCmd(t.Context(), "test")
	if !errors.Is(err, winrs.ErrCommandFailed) || result == nil || result.ExitCode != -1 || result.Stdout != winrsExpectedOutput || deletes.Load() != 1 {
		t.Fatalf("result=%+v error=%v deletes=%d", result, err, deletes.Load())
	}
}

func TestWinRSReadinessClosesWithClient(t *testing.T) {
	client, _ := newWinRSFixture(t, func(http.ResponseWriter, *http.Request) string {
		t.Fatal("no remote calls expected")
		return ""
	})
	if err := client.ConnectWSManOnly(t.Context()); err != nil || !client.IsConnected() || client.psrpPool != nil {
		t.Fatalf("WinRS-only readiness: %v", err)
	}
	if err := client.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ExecuteCmd(t.Context(), "test"); !errors.Is(err, ErrNotConnected) || client.IsConnected() {
		t.Fatalf("command after close returned %v", err)
	}
	if _, err := client.ExecuteCmdStream(t.Context(), "test"); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("stream after close returned %v", err)
	}
}
