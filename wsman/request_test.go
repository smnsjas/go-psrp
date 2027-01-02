package wsman

import (
	"context"
	"encoding/xml"
	"errors"
	"io"
	"math"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrp/wsman/transport"
)

const (
	pullTimeout = "PT20S"
	shellLocale = "en-US"
)

func TestRequestHeaderDefaults(t *testing.T) {
	c := NewClient("", nil)
	const standard = "PT60S"
	for _, tc := range []struct {
		action, timeout, locale string
	}{
		{ActionCreate, standard, shellLocale},
		{ActionCommand, standard, shellLocale},
		{ActionSend, standard, shellLocale},
		{ActionConnect, standard, shellLocale},
		{ActionReceive, "PT1S", shellLocale},
		{ActionSignal, standard, shellLocale},
		{ActionPull, pullTimeout, ""},
		{ActionSubscribe, standard, ""},
		{ActionUnsubscribe, standard, ""},
		{ActionEnumerate, standard, ""},
		{ActionDelete, standard, shellLocale},
		{ActionDisconnect, standard, shellLocale},
		{ActionReconnect, standard, shellLocale},
	} {
		t.Run(tc.action, func(t *testing.T) {
			h := c.newRequest(tc.action).Header
			if h.MaxEnvelopeSize == nil || h.MaxEnvelopeSize.Value != 512000 || h.MaxEnvelopeSize.MustUnderstand != xmlTrue {
				t.Fatalf("MaxEnvelopeSize = %+v", h.MaxEnvelopeSize)
			}
			if h.Action.Value != tc.action || h.OperationTimeout != tc.timeout {
				t.Fatalf("action %s, operation timeout %s", h.Action.Value, h.OperationTimeout)
			}
			if tc.locale == "" {
				if h.Locale != nil || h.DataLocale != nil {
					t.Fatal("unexpected locale headers")
				}
			} else if h.Locale == nil || h.DataLocale == nil || h.Locale.Lang != tc.locale || h.DataLocale.Lang != tc.locale {
				t.Fatalf("locale %v, data locale %v", h.Locale, h.DataLocale)
			}
		})
	}
}

func TestShellLocales(t *testing.T) {
	const (
		messageLang = "es-ES"
		dataLang    = "zh-Hant-TW"
	)
	for _, tc := range []struct {
		opts         RequestOptions
		locale, data string
	}{
		{RequestOptions{}, shellLocale, shellLocale},
		{RequestOptions{Locale: messageLang}, messageLang, messageLang},
		{RequestOptions{DataLocale: dataLang}, shellLocale, dataLang},
		{RequestOptions{Locale: messageLang, DataLocale: dataLang}, messageLang, dataLang},
	} {
		locale, data := tc.opts.ShellLocales()
		if locale != tc.locale || data != tc.data {
			t.Errorf("ShellLocales(%+v) = %q, %q", tc.opts, locale, data)
		}
	}
}

func TestRequestOverrides(t *testing.T) {
	const operationTimeout = "PT150S"
	opts := RequestOptions{
		Locale: "fr-CA", OperationTimeout: 150 * time.Second, ReceiveTimeout: 1500 * time.Millisecond,
		NetworkDelay: 750 * time.Millisecond, // Never included in the wire timeout.
	}
	c, err := NewClientWithOptions("", nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	for action, want := range map[string]string{
		ActionConnect: operationTimeout, ActionReceive: "PT1.5S", ActionSend: operationTimeout,
		ActionPull: pullTimeout, ActionEnumerate: operationTimeout,
		ActionDelete: operationTimeout, ActionSignal: operationTimeout,
		ActionDisconnect: operationTimeout, ActionReconnect: operationTimeout,
	} {
		h := c.newRequest(action).Header
		if h.Locale == nil || h.DataLocale == nil || h.Locale.Lang != opts.Locale || h.DataLocale.Lang != opts.Locale {
			t.Errorf("%s failed to apply locale to both headers", action)
		}
		if h.OperationTimeout != want {
			t.Errorf("%s timeout = %s, want %s", action, h.OperationTimeout, want)
		}
	}
}

func shellSOAPBody(t *testing.T, req *http.Request) []byte {
	t.Helper()
	defer func() { _ = req.Body.Close() }()
	body, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatal(err)
	}
	if req.Header.Get("Content-Type") != "application/soap+xml;charset=UTF-8" ||
		req.ContentLength != int64(len(body)) || len(req.TransferEncoding) != 0 {
		t.Fatal("expected a fixed-length UTF-8 SOAP request")
	}
	return body
}

func shellAck(action, body string) string {
	return `<Envelope xmlns="` + NsSoap + `"><Header><Action xmlns="` + NsAddressing + `">` +
		action + `</Action></Header><Body>` + body + `</Body></Envelope>`
}

func TestShellWireHeaders(t *testing.T) {
	tr := transport.NewHTTPTransport()
	opts := RequestOptions{Locale: "es-MX", DataLocale: "de-DE"}
	c, err := NewClientWithOptions("https://example.test/wsman", tr, opts)
	if err != nil {
		t.Fatal(err)
	}
	seen := make(map[uuid.UUID]bool)
	tr.Client().Transport = &MockTransport{RoundTripFunc: func(req *http.Request) (*http.Response, error) {
		body := shellSOAPBody(t, req)
		type localeHeader struct {
			Lang           string `xml:"http://www.w3.org/XML/1998/namespace lang,attr"`
			MustUnderstand bool   `xml:"http://www.w3.org/2003/05/soap-envelope mustUnderstand,attr"`
		}
		var wire struct {
			Action     string       `xml:"Header>Action"`
			MessageID  string       `xml:"Header>MessageID"`
			SessionID  string       `xml:"Header>SessionId"`
			Locale     localeHeader `xml:"Header>Locale"`
			DataLocale localeHeader `xml:"Header>DataLocale"`
			MaxSize    int          `xml:"Header>MaxEnvelopeSize"`
			Value      string       `xml:"Body>Value"`
		}
		if err := xml.Unmarshal(body, &wire); err != nil {
			return nil, err
		}
		id, err := uuid.Parse(strings.TrimPrefix(wire.MessageID, "uuid:"))
		if err != nil || !strings.HasPrefix(wire.MessageID, "uuid:") || seen[id] {
			t.Fatalf("invalid or repeated message ID %q", wire.MessageID)
		}
		seen[id] = true
		if wire.SessionID != c.SessionID() || wire.MaxSize != 500*1024 ||
			wire.Locale != (localeHeader{Lang: opts.Locale}) || wire.DataLocale != (localeHeader{Lang: opts.DataLocale}) ||
			wire.Value != "é東京" {
			t.Fatalf("incorrect shell request: %+v", wire)
		}
		reply := shellAck(wire.Action+"Response", "")
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(reply))}, nil
	}}
	actions := []string{ActionCreate, ActionCommand, ActionSend, ActionReceive, ActionSignal,
		ActionDisconnect, ActionReconnect, ActionConnect, ActionDelete}
	for _, action := range actions {
		req := c.newRequest(action)
		req.WithBody([]byte(`<Value>é東京</Value>`))
		if err := c.sendEnvelope(t.Context(), req); err != nil {
			t.Fatalf("%s: %v", action, err)
		}
	}
	if len(seen) != len(actions) {
		t.Fatalf("got %d requests, want %d", len(seen), len(actions))
	}
}

func TestReceiveKeepaliveAndUnknownState(t *testing.T) {
	const state = "urn:example:FutureState"
	const response = `<Envelope xmlns="` + NsSoap + `"><Body><ReceiveResponse xmlns="` + NsShell + `">
		<CommandState CommandId="cmd" State="` + state + `"><ExitCode>0</ExitCode></CommandState>
		</ReceiveResponse></Body></Envelope>`
	tr := transport.NewHTTPTransport()
	tr.Client().Transport = &MockTransport{RoundTripFunc: func(req *http.Request) (*http.Response, error) {
		defer func() { _ = req.Body.Close() }()
		var wire struct {
			Options []Option `xml:"Header>OptionSet>Option"`
		}
		if err := xml.NewDecoder(req.Body).Decode(&wire); err != nil {
			return nil, err
		}
		want := Option{Name: "WSMAN_CMDSHELL_OPTION_KEEPALIVE", Value: "true"}
		if len(wire.Options) != 1 || wire.Options[0] != want {
			t.Fatalf("Receive options = %+v", wire.Options)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(response))}, nil
	}}
	c := NewClient("https://example.test/wsman", tr)
	result, err := c.Receive(t.Context(), dummyEPR(), "cmd")
	if err != nil {
		t.Fatal(err)
	}
	// Only an explicit Done state can publish a final exit status.
	if _, known := result.ExitStatus(); result.CommandState != state || result.Completed() || known {
		t.Fatalf("unexpected handling of unknown state: %+v", result)
	}
}

func TestOperationDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := transport.NewHTTPTransport()
		tr.Client().Transport = &MockTransport{RoundTripFunc: func(req *http.Request) (*http.Response, error) {
			_ = req.Body.Close()
			<-req.Context().Done()
			return nil, req.Context().Err()
		}}
		c := NewClient("https://example.test/wsman", tr)
		check := func(want time.Duration, call func() error) {
			t.Helper()
			start := time.Now()
			err := call()
			if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != want {
				t.Errorf("stalled request ended after %v, want %v: %v", time.Since(start), want, err)
			}
		}
		ctx := t.Context()
		epr := dummyEPR()
		check(65*time.Second, func() error { return c.Delete(ctx, epr) })
		check(6*time.Second, func() error {
			_, err := c.Receive(ctx, epr, "cmd")
			return err
		})
		check(8*time.Second, func() error {
			_, err := c.PullWithOptions(ctx, NsShell, "cursor", PullOptions{OperationTimeout: 3 * time.Second})
			return err
		})
		opts := RequestOptions{
			OperationTimeout: 2 * time.Second, ReceiveTimeout: 750 * time.Millisecond,
			NetworkDelay: 1250 * time.Millisecond,
		}
		c, err := NewClientWithOptions(c.endpoint, tr, opts)
		if err != nil {
			t.Fatal(err)
		}
		check(3250*time.Millisecond, func() error { return c.Delete(ctx, epr) })
		check(2*time.Second, func() error {
			_, err := c.Receive(ctx, epr, "cmd")
			return err
		})
		check(21250*time.Millisecond, func() error {
			_, err := c.Pull(ctx, NsShell, "cursor", 1)
			return err
		})
		check(4250*time.Millisecond, func() error {
			_, err := c.PullWithOptions(ctx, NsShell, "cursor", PullOptions{OperationTimeout: 3 * time.Second})
			return err
		})
		short, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
		defer cancel()
		check(300*time.Millisecond, func() error { return c.Delete(short, epr) })
		tr.Client().Timeout = 2 * time.Second
		check(2*time.Second, func() error { return c.Delete(ctx, epr) })
	})
}

func TestInvalidRequestOptions(t *testing.T) {
	for _, opts := range []RequestOptions{
		{Locale: "en_US"}, {DataLocale: "en\nUS"}, {Locale: " "},
		{ReceiveTimeout: -1}, {OperationTimeout: -1},
		{NetworkDelay: -1}, {NetworkDelay: 499 * time.Millisecond},
		{NetworkDelay: 500*time.Millisecond + time.Nanosecond},
		{NetworkDelay: (math.MaxUint32 + 1) * time.Millisecond},
		{NetworkDelay: math.MaxInt64}, {OperationTimeout: math.MaxInt64},
	} {
		if _, err := NewClientWithOptions("", nil, opts); err == nil {
			t.Errorf("accepted invalid settings %+v", opts)
		}
	}
}

func TestNetworkDelayTimerLimit(t *testing.T) {
	const maxTimer = math.MaxUint32 * time.Millisecond
	for _, delay := range []time.Duration{500 * time.Millisecond, 7 * time.Second} {
		limit := maxTimer - delay
		opts := RequestOptions{NetworkDelay: delay, OperationTimeout: limit, ReceiveTimeout: limit}
		c, err := NewClientWithOptions("", nil, opts)
		if err != nil {
			t.Fatal(err)
		}
		if err := opts.ValidatePull(PullOptions{OperationTimeout: limit}); err != nil {
			t.Fatalf("rejected maximum Pull timer with %v delay: %v", delay, err)
		}
		for _, d := range []time.Duration{limit + time.Nanosecond, math.MaxInt64} {
			if err := (RequestOptions{NetworkDelay: delay, OperationTimeout: d}).Validate(); err == nil {
				t.Errorf("accepted operation %v plus %v", d, delay)
			}
			if err := (RequestOptions{NetworkDelay: delay, ReceiveTimeout: d}).Validate(); err == nil {
				t.Errorf("accepted receive %v plus %v", d, delay)
			}
			if _, err := c.PullWithOptions(t.Context(), "", "", PullOptions{OperationTimeout: d}); err == nil {
				t.Errorf("accepted Pull %v plus %v", d, delay)
			}
		}
	}
	// Even with short custom deadlines, enumeration can issue a 20-second Pull.
	opts := RequestOptions{NetworkDelay: maxTimer - 20*time.Second, OperationTimeout: time.Second}
	if err := opts.Validate(); err != nil {
		t.Fatal(err)
	}
	opts.NetworkDelay += time.Millisecond
	if err := opts.Validate(); err == nil {
		t.Error("accepted delay exceeding the timer limit with the default Pull")
	}
	if err := (RequestOptions{NetworkDelay: maxTimer - time.Minute + time.Millisecond}).Validate(); err == nil {
		t.Error("accepted delay exceeding the timer limit with the default operation timeout")
	}
}

func TestOperationTimerLimit(t *testing.T) {
	const limit = math.MaxUint32*time.Millisecond - 5*time.Second
	for _, d := range []time.Duration{limit, limit + time.Nanosecond} {
		for name, err := range map[string]error{
			"operation": (RequestOptions{OperationTimeout: d}).Validate(),
			"receive":   (RequestOptions{ReceiveTimeout: d}).Validate(),
			"pull":      (PullOptions{OperationTimeout: d}).Validate(),
		} {
			if (err != nil) != (d > limit) {
				t.Errorf("%s timeout %s validation error = %v", name, d, err)
			}
		}
	}
}

func TestShellLifecycleTargets(t *testing.T) {
	tr := transport.NewHTTPTransport()
	c := NewClient("https://example.test/wsman", tr)
	epr := dummyEPR()
	epr.ResourceURI = "http://schemas.microsoft.com/powershell/Other"
	for _, tc := range []struct {
		action string
		send   func(context.Context, *EndpointReference) error
	}{
		{ActionDisconnect, c.Disconnect},
		{ActionDelete, c.Delete},
	} {
		sent := false
		tr.Client().Transport = &MockTransport{RoundTripFunc: func(req *http.Request) (*http.Response, error) {
			sent = true
			defer func() { _ = req.Body.Close() }()
			var wire struct {
				Action   string   `xml:"Header>Action"`
				To       string   `xml:"Header>To"`
				Resource string   `xml:"Header>ResourceURI"`
				Selector Selector `xml:"Header>SelectorSet>Selector"`
			}
			if err := xml.NewDecoder(req.Body).Decode(&wire); err != nil {
				return nil, err
			}
			if wire.Action != tc.action || wire.To != epr.Address || wire.Resource != epr.ResourceURI || wire.Selector != epr.Selectors[0] {
				t.Errorf("unexpected shell target for %s: %+v", tc.action, wire)
			}
			reply := shellAck(wire.Action+"Response", "")
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(reply))}, nil
		}}
		if err := tc.send(t.Context(), epr); err != nil {
			t.Fatal(err)
		}
		if !sent {
			t.Errorf("missing %s request", tc.action)
		}
	}
}

func TestReconnectResourceURI(t *testing.T) {
	const custom = "http://schemas.microsoft.com/powershell/Custom.Endpoint"
	tr := transport.NewHTTPTransport()
	client := NewClient("https://example.test/wsman", tr)
	selector := dummyEPR().Selectors[0]
	wantResource := ResourceURIPowerShell
	tr.Client().Transport = &MockTransport{RoundTripFunc: func(req *http.Request) (*http.Response, error) {
		defer func() { _ = req.Body.Close() }()
		var wire struct {
			Action   string   `xml:"Header>Action"`
			Resource string   `xml:"Header>ResourceURI"`
			Selector Selector `xml:"Header>SelectorSet>Selector"`
			Body     *Body    `xml:"http://www.w3.org/2003/05/soap-envelope Body"`
		}
		if err := xml.NewDecoder(req.Body).Decode(&wire); err != nil {
			return nil, err
		}
		if wire.Action != ActionReconnect || wire.Resource != wantResource || wire.Selector != selector {
			t.Fatalf("unexpected reconnect request: %+v", wire)
		}
		if wire.Body == nil || len(wire.Body.Content) != 0 {
			t.Fatal("expected an empty SOAP body for shell Reconnect")
		}
		reply := shellAck(ActionReconnectResponse, "")
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(reply))}, nil
	}}
	if err := client.Reconnect(t.Context(), selector.Value); err != nil {
		t.Fatal(err)
	}
	wantResource = custom
	if err := client.ReconnectWithResourceURI(t.Context(), selector.Value, custom); err != nil {
		t.Fatal(err)
	}
	if err := client.ReconnectWithResourceURI(t.Context(), selector.Value, ""); err == nil {
		t.Fatal("accepted missing resource URI")
	}
}

func TestShellLifecycleAcknowledgments(t *testing.T) {
	tr := transport.NewHTTPTransport()
	c := NewClient("https://example.test/wsman", tr)
	epr := dummyEPR()
	ctx := t.Context()
	for _, tc := range []struct {
		action string
		call   func() error
	}{
		{ActionDeleteResponse, func() error { return c.Delete(ctx, epr) }},
		{ActionDisconnectResponse, func() error { return c.Disconnect(ctx, epr) }},
		{ActionReconnectResponse, func() error { return c.Reconnect(ctx, epr.ShellID()) }},
	} {
		t.Run(tc.action, func(t *testing.T) {
			var reply string
			tr.Client().Transport = &MockTransport{RoundTripFunc: func(req *http.Request) (*http.Response, error) {
				_ = req.Body.Close()
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(reply))}, nil
			}}
			for _, invalid := range []string{
				"", `<Envelope xmlns="` + NsSoap + `"><Body/></Envelope>`,
				shellAck(ActionSignalResponse, ""),
				strings.Replace(shellAck(tc.action, ""), NsAddressing, "urn:wrong", 1),
			} {
				reply = invalid
				if err := tc.call(); err == nil {
					t.Errorf("accepted %q", invalid)
				}
			}
			reply = shellAck(tc.action, "")
			if err := tc.call(); err != nil {
				t.Fatal(err)
			}
			reply = shellAck(tc.action, `<Resource xmlns="urn:resource"/>`)
			if err := tc.call(); (err == nil) != (tc.action == ActionDeleteResponse) {
				t.Errorf("unexpected result for resource body: %v", err)
			}
			reply = `<Envelope xmlns="` + NsSoap + `"><Body><Fault><Code><Value>Sender</Value></Code><Reason><Text>rejected</Text></Reason></Fault></Body></Envelope>`
			if err := tc.call(); !IsFault(err) {
				t.Errorf("expected SOAP fault, got %v", err)
			}
		})
	}
}

func TestSOAPResponseCorrelation(t *testing.T) {
	const (
		reply       = `<a:RelatesTo> uuid:abcdef01-2345-6789-abcd-ef0123456789 </a:RelatesTo>`
		other       = `<a:RelatesTo>uuid:11111111-1111-1111-1111-111111111111</a:RelatesTo>`
		action      = `<a:Action>` + ActionDeleteResponse + `</a:Action>`
		faultAction = `<a:Action>` + NsAddressing + `/fault</a:Action>`
	)
	for _, test := range []struct {
		name, header         string
		status               int
		wantError, wantFault bool
	}{
		{"omitted", "", 200, true, false},
		{"matching", action + reply, 200, false, false},
		{"unrelated", action + reply + `<a:RelatesTo RelationshipType="x:Trace">other</a:RelatesTo>`, 200, false, false},
		{"different request", action + other, 200, true, false},
		{"conflicting replies", other + reply, 200, true, false},
		{"different operation", `<a:Action>` + ActionSendResponse + `</a:Action>`, 200, true, false},
		{"duplicate action", action + action, 200, true, false},
		{"matching fault", faultAction + reply, 500, true, true},
		{"unrelated fault", faultAction + other, 500, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := ""
			if test.status == http.StatusInternalServerError {
				body = `<Fault><Code><Value>Sender</Value></Code><Reason><Text>rejected</Text></Reason></Fault>`
			}
			data := `<Envelope xmlns="` + NsSoap + `" xmlns:a="` + NsAddressing + `" xmlns:x="urn:trace">
				<Header>` + test.header + `</Header><Body>` + body + `</Body></Envelope>`
			tr := transport.NewHTTPTransport()
			tr.Client().Transport = &MockTransport{RoundTripFunc: func(req *http.Request) (*http.Response, error) {
				_ = req.Body.Close()
				return &http.Response{StatusCode: test.status, Body: io.NopCloser(strings.NewReader(data))}, nil
			}}
			c := NewClient("https://example.test/wsman", tr)
			request := c.shellRequest(ActionDelete, dummyEPR())
			request.WithMessageID("uuid:ABCDEF01-2345-6789-ABCD-EF0123456789")
			err := c.sendEnvelope(t.Context(), request)
			if (err != nil) != test.wantError || IsFault(err) != test.wantFault {
				t.Fatalf("sendEnvelope returned %v, want error %t and fault %t", err, test.wantError, test.wantFault)
			}
		})
	}
}

func TestSOAPResponseSize(t *testing.T) {
	envelope := shellAck(ActionDeleteResponse, "")
	tr := transport.NewHTTPTransport()
	c := NewClient("https://example.test/wsman", tr)
	reply := envelope + strings.Repeat(" ", 512000-len(envelope))
	tr.Client().Transport = &MockTransport{RoundTripFunc: func(req *http.Request) (*http.Response, error) {
		_ = req.Body.Close()
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(reply))}, nil
	}}
	if err := c.Delete(t.Context(), dummyEPR()); err != nil {
		t.Fatal(err)
	}
	reply += " "
	if err := c.Delete(t.Context(), dummyEPR()); !errors.Is(err, transport.ErrResponseTooLarge) {
		t.Fatalf("oversized reply: %v", err)
	}
}
