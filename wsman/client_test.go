package wsman

import (
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/smnsjas/go-psrp/wsman/transport"
)

// TestClient_Create verifies the Create operation builds correct SOAP envelope.
func TestClient_Create(t *testing.T) {
	var receivedBody string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(body)
		receivedBody = string(body)

		// Return a mock Create response with EndpointReference
		response := `<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
            xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
            xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Body>
    <t:ResourceCreated xmlns:t="http://schemas.xmlsoap.org/ws/2004/09/transfer">
      <a:Address>http://localhost:5985/wsman</a:Address>
      <a:ReferenceParameters>
        <w:ResourceURI>http://schemas.microsoft.com/powershell/Microsoft.PowerShell</w:ResourceURI>
        <w:SelectorSet>
          <w:Selector Name="ShellID">11111111-1111-1111-1111-111111111111</w:Selector>
        </w:SelectorSet>
      </a:ReferenceParameters>
    </t:ResourceCreated>
  </s:Body>
</s:Envelope>`
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(response))
	}))
	defer server.Close()

	client := NewClient(server.URL, transport.NewHTTPTransport())

	const protocol, version, handshake = "protocolversion", "2.3", "aGk="
	epr, err := client.Create(context.Background(), map[string]string{protocol: version}, handshake)
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Verify EPR is valid
	if id := epr.ShellID(); id != "11111111-1111-1111-1111-111111111111" {
		t.Fatalf("unexpected shell ID %q", id)
	}
	if epr.Address == "" {
		t.Error("EPR Address is empty")
	}
	if epr.ResourceURI != ResourceURIPowerShell {
		t.Errorf("EPR ResourceURI = %q, want %q", epr.ResourceURI, ResourceURIPowerShell)
	}

	// Verify request contained correct action
	if !strings.Contains(receivedBody, ActionCreate) {
		t.Errorf("request missing Create action")
	}

	// Verify request contained PowerShell resource URI
	if !strings.Contains(receivedBody, ResourceURIPowerShell) {
		t.Errorf("request missing PowerShell resource URI")
	}
	var wire struct {
		Option Option `xml:"Header>OptionSet>Option"`
		Shell  struct {
			ID       string `xml:"ShellId,attr"`
			Input    string `xml:"InputStreams"`
			Output   string `xml:"OutputStreams"`
			Creation string `xml:"http://schemas.microsoft.com/powershell creationXml"`
		} `xml:"Body>Shell"`
	}
	if err := xml.Unmarshal([]byte(receivedBody), &wire); err != nil {
		t.Fatal(err)
	}
	want := Option{Name: protocol, MustComply: xmlTrue, Value: version}
	if wire.Option != want || wire.Shell.ID == "" || wire.Shell.Input != "stdin pr" || wire.Shell.Output != shellStreamStdout || wire.Shell.Creation != handshake {
		t.Errorf("PowerShell creation = %+v", wire)
	}
}

func TestCreateRejectsInvalidShellSelectors(t *testing.T) {
	var missing *EndpointReference
	if id := missing.ShellID(); id != "" {
		t.Fatalf("nil endpoint reference returned shell ID %q", id)
	}
	for _, test := range []struct {
		name      string
		selectors string
	}{
		{"missing", `<Selector Name="Other">value</Selector>`},
		{"blank", `<Selector Name="ShellId"> </Selector>`},
		{"ambiguous", `<Selector Name="ShellId">one</Selector><Selector Name="ShellID">two</Selector>`},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, `<Envelope xmlns="`+NsSoap+`"><Body>
					<ResourceCreated xmlns="`+NsTransfer+`"><ReferenceParameters xmlns="`+NsAddressing+`"><SelectorSet xmlns="`+NsWsman+`">`+test.selectors+`</SelectorSet>
					</ReferenceParameters></ResourceCreated></Body></Envelope>`)
			}))
			defer server.Close()

			client := NewClient(server.URL, transport.NewHTTPTransport())
			if epr, err := client.Create(t.Context(), nil, ""); err == nil || epr != nil {
				t.Fatalf("Create = %+v, %v, want nil and an error", epr, err)
			}
		})
	}
}

func dummyEPR() *EndpointReference {
	return &EndpointReference{
		Address:     "http://localhost:5985/wsman",
		ResourceURI: ResourceURIPowerShell,
		Selectors: []Selector{
			{Name: "ShellId", Value: "test-shell-id"},
		},
	}
}

// TestClient_Command verifies the Command operation.
func TestClient_Command(t *testing.T) {
	var receivedBody string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(body)
		receivedBody = string(body)

		response := `<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Body>
    <rsp:CommandResponse>
      <rsp:CommandId>22222222-2222-2222-2222-222222222222</rsp:CommandId>
    </rsp:CommandResponse>
  </s:Body>
</s:Envelope>`
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(response))
	}))
	defer server.Close()

	client := NewClient(server.URL, transport.NewHTTPTransport())

	epr := dummyEPR()
	commandID, err := client.Command(context.Background(), epr, "", "")
	if err != nil {
		t.Fatalf("Command failed: %v", err)
	}

	if commandID != "22222222-2222-2222-2222-222222222222" {
		t.Errorf("commandID = %q, want %q", commandID, "22222222-2222-2222-2222-222222222222")
	}

	if !strings.Contains(receivedBody, ActionCommand) {
		t.Errorf("request missing Command action")
	}
	var request struct {
		To string `xml:"Header>To"`
	}
	if err := xml.Unmarshal([]byte(receivedBody), &request); err != nil || request.To != epr.Address {
		t.Errorf("Command To = %q, want shell address %q (decode error %v)", request.To, epr.Address, err)
	}

	if !strings.Contains(receivedBody, "test-shell-id") {
		t.Errorf("request missing shell ID selector")
	}
}

// TestClient_Send verifies the Send operation.
func TestClient_Send(t *testing.T) {
	var receivedBody string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(body)
		receivedBody = string(body)

		sendOKResponse(w)
	}))
	defer server.Close()

	client := NewClient(server.URL, transport.NewHTTPTransport())

	err := client.Send(context.Background(), dummyEPR(), "command-id", "stdin", []byte("test-data"))
	if err != nil {
		t.Fatalf("Send failed: %v", err)
	}

	if !strings.Contains(receivedBody, ActionSend) {
		t.Errorf("request missing Send action")
	}

	// Data should be base64 encoded in the stream
	if !strings.Contains(receivedBody, "Stream") {
		t.Errorf("request missing Stream element")
	}
}

func TestSendDesiredStream(t *testing.T) {
	const id, stream = "job", "stdin"
	const desired = `<DesiredStream Name="stdin" CommandId="job"/>`
	for _, tc := range []struct {
		hint  string
		valid bool
	}{
		{"", true},
		{desired, true},
		{`<DesiredStream Name="pr"/>`, true},
		{`<DesiredStream Name="stdin" CommandId="job" End="false" EndUnit="1"/>`, true},
		{`<DesiredStream Name="stdin" EndUnit="yes"/>`, false},
		{`<DesiredStream Name="stdin" CommandId="other"/>`, false},
		{`<DesiredStream/>`, false},
		{desired + desired, false},
	} {
		tr := transport.NewHTTPTransport()
		tr.Client().Transport = &MockTransport{RoundTripFunc: func(req *http.Request) (*http.Response, error) {
			defer func() { _ = req.Body.Close() }()
			var sent struct {
				Stream struct {
					Name      string `xml:"Name,attr"`
					CommandID string `xml:"CommandId,attr"`
				} `xml:"Body>Send>Stream"`
			}
			if err := xml.NewDecoder(req.Body).Decode(&sent); err != nil {
				return nil, err
			}
			if sent.Stream.Name != stream || sent.Stream.CommandID != id {
				t.Errorf("input redirected to %+v", sent.Stream)
			}
			body := shellAck(ActionSendResponse, `<SendResponse xmlns="`+NsShell+`">`+tc.hint+`</SendResponse>`)
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
		}}
		c := NewClient("https://example.test/wsman", tr)
		if err := c.Send(t.Context(), dummyEPR(), id, stream, nil); (err == nil) != tc.valid {
			t.Errorf("Send(%q) = %v", tc.hint, err)
		}
		if tc.valid {
			if err := c.Send(t.Context(), dummyEPR(), id, stream, []byte("next")); err != nil {
				t.Errorf("send after hint %q: %v", tc.hint, err)
			}
		}
	}
}

func TestShellReplyNamespaces(t *testing.T) {
	const selector = `<SelectorSet xmlns="` + NsWsman + `"><Selector Name="ShellId">id</Selector></SelectorSet>`
	const created = `<ResourceCreated xmlns="` + NsTransfer + `"><ReferenceParameters xmlns="` + NsAddressing + `">` +
		selector + `</ReferenceParameters></ResourceCreated>`
	tr := transport.NewHTTPTransport()
	c := NewClient("https://example.test/wsman", tr)
	var reply string
	tr.Client().Transport = &MockTransport{RoundTripFunc: func(req *http.Request) (*http.Response, error) {
		_ = req.Body.Close()
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(reply))}, nil
	}}
	for _, ns := range []string{NsTransfer, NsAddressing, NsWsman} {
		reply = shellAck(ActionCreateResponse, strings.Replace(created, ns, "urn:foreign", 1))
		if epr, err := c.Create(t.Context(), nil, ""); err == nil || epr != nil {
			t.Errorf("accepted shell reference with foreign %s namespace", ns)
		}
	}
	for _, ids := range []string{`<CommandId xmlns="urn:foreign">a</CommandId>`, `<CommandId>a</CommandId><CommandId>b</CommandId>`} {
		reply = shellAck(ActionCommandResponse, `<CommandResponse xmlns="`+NsShell+`">`+ids+`</CommandResponse>`)
		if id, err := c.Command(t.Context(), dummyEPR(), "", ""); err == nil || id != "" {
			t.Errorf("accepted invalid command identity %q", ids)
		}
	}
}

func TestRejectInvalidShellInput(t *testing.T) {
	tr := transport.NewHTTPTransport()
	tr.Client().Transport = &MockTransport{RoundTripFunc: func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid input was sent")
		return nil, nil
	}}
	c := NewClient("https://example.test/wsman", tr)
	ctx, epr := t.Context(), dummyEPR()
	for _, env := range []map[string]string{
		{"": "value"}, {"a=b": ""}, {"bad\x00name": ""}, {"CTRL": "a\x1fb"}, {"UTF8": "\xff"},
	} {
		if _, err := c.CreateWinRSShell(ctx, nil, "", env); err == nil {
			t.Error("accepted invalid environment variable")
		}
	}
	if _, err := c.CreateWinRSShell(ctx, nil, "bad\x00dir", nil); err == nil {
		t.Error("accepted invalid working directory")
	}
	for _, name := range []string{"", "foo bar", "foo\nbar", "\x00"} {
		if err := c.Send(ctx, epr, "", name, nil); err == nil {
			t.Errorf("accepted stream %q", name)
		}
	}
	const invalidID = "job\x00"
	if err := c.Send(ctx, epr, invalidID, "stdin", nil); err == nil {
		t.Error("accepted invalid Send target")
	}
	if _, err := c.Receive(ctx, epr, invalidID); err == nil {
		t.Error("accepted invalid Receive target")
	}
	if err := c.Signal(ctx, epr, invalidID, SignalTerminate); err == nil {
		t.Error("accepted invalid Signal target")
	}
	if err := c.Signal(ctx, epr, "", ""); err == nil {
		t.Error("accepted empty Signal code")
	}
	epr.ResourceURI = ResourceURIWinRS
	if err := c.Send(ctx, epr, "", "stdin", nil); err == nil {
		t.Error("accepted WinRS input without a command target")
	}
}

// TestClient_Receive verifies the Receive operation.
func TestClient_Receive(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Return mock receive response with base64 encoded data
		response := `<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Body>
    <rsp:ReceiveResponse>
      <rsp:Stream Name="stdout" CommandId="cmd-id">dGVz</rsp:Stream>
      <rsp:Stream Name="stdout" CommandId="cmd-id">dC1k&#x9;Y&#xD;&#xA;XRh </rsp:Stream>
      <rsp:CommandState CommandId="cmd-id" State="Running"/>
    </rsp:ReceiveResponse>
  </s:Body>
</s:Envelope>`
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(response))
	}))
	defer server.Close()

	client := NewClient(server.URL, transport.NewHTTPTransport())

	result, err := client.Receive(t.Context(), dummyEPR(), "cmd-id")
	if err != nil {
		t.Fatalf("Receive failed: %v", err)
	}

	// XML base64Binary permits spaces, tabs and line breaks in a stream.
	if string(result.Stdout) != "test-data" {
		t.Errorf("stdout = %q, want %q", string(result.Stdout), "test-data")
	}
}

func TestCommandAcknowledgments(t *testing.T) {
	for _, body := range []string{"", "<Other/>", `<SignalResponse xmlns="urn:wrong"/>`} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if body == "" {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			_, _ = io.WriteString(w, `<Envelope xmlns="`+NsSoap+`"><Body>`+body+`</Body></Envelope>`)
		}))
		c := NewClient(server.URL, transport.NewHTTPTransport())
		if err := c.Signal(t.Context(), dummyEPR(), "cmd", SignalTerminate); err == nil {
			t.Errorf("Signal accepted %q", body)
		}
		if err := c.Send(t.Context(), dummyEPR(), "cmd", "stdin", []byte("input")); err == nil {
			t.Errorf("Send accepted %q", body)
		}
		server.Close()
	}
}

// TestClient_Signal verifies the Signal operation.
func TestClient_Signal(t *testing.T) {
	const id = "command&1"
	for _, tc := range []struct {
		name, commandID, code string
	}{
		{"shell target", "", SignalCtrlC},
		{"pipeline", id, SignalTerminate},
		{"break", id, SignalCtrlBreak},
		{"specified PowerShell stop", id, "powershell/signal/ctrl_c"},
		{"native PowerShell stop", id, "powershell/signal/crtl_c"},
		{"extension", id, "urn:custom:interrupt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req struct {
					Action string `xml:"Header>Action"`
					Signal struct {
						CommandID *string `xml:"CommandId,attr"`
						Code      string  `xml:"Code"`
					} `xml:"Body>Signal"`
				}
				if err := xml.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Error(err)
				}
				if req.Action != ActionSignal || req.Signal.Code != tc.code {
					t.Errorf("unexpected action or signal code: %q, %q", req.Action, req.Signal.Code)
				}
				id := req.Signal.CommandID
				if tc.commandID == "" {
					if id != nil {
						t.Errorf("pool signal must omit CommandId, got %q", *id)
					}
				} else if id == nil || *id != tc.commandID {
					t.Errorf("expected CommandId %q", tc.commandID)
				}
				w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
				_, _ = io.WriteString(w, `<Envelope xmlns="http://www.w3.org/2003/05/soap-envelope"><Body><SignalResponse xmlns="`+NsShell+`"/></Body></Envelope>`)
			}))
			defer server.Close()

			client := NewClient(server.URL, transport.NewHTTPTransport())
			if err := client.Signal(t.Context(), dummyEPR(), tc.commandID, tc.code); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestClient_Delete verifies the Delete operation.
func TestClient_Delete(t *testing.T) {
	var receivedBody string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(body)
		receivedBody = string(body)

		response := shellAck(ActionDeleteResponse, "")
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(response))
	}))
	defer server.Close()

	client := NewClient(server.URL, transport.NewHTTPTransport())

	err := client.Delete(context.Background(), dummyEPR())
	if err != nil {
		t.Fatalf("Delete failed: %v", err)
	}

	if !strings.Contains(receivedBody, ActionDelete) {
		t.Errorf("request missing Delete action")
	}
}

func TestReceiveNoContent(t *testing.T) {
	const reply = `<Envelope xmlns="http://www.w3.org/2003/05/soap-envelope">
	<Body><ReceiveResponse xmlns="` + NsShell + `"><Stream Name="stdout" End="true">YQ==</Stream></ReceiveResponse></Body></Envelope>`
	for _, tc := range []struct {
		name, command        string
		first, second, polls int
		wantData             bool
	}{
		{"shell", "", 204, 200, 2, true},
		{"repeated", "", 204, 204, 2, false},
		{"command", "cmd", 204, 200, 1, false},
		{"empty OK", "", 200, 200, 1, false},
		{"server error", "", 500, 200, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var polls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if polls.Add(1) == 1 {
					w.WriteHeader(tc.first)
					return
				}
				w.WriteHeader(tc.second)
				if tc.second == http.StatusOK {
					_, _ = io.WriteString(w, reply)
				}
			}))
			defer server.Close()
			client := NewClient(server.URL, transport.NewHTTPTransport())
			result, err := client.Receive(t.Context(), dummyEPR(), tc.command)
			if tc.wantData {
				if err != nil || result == nil || result.Completed() || string(result.Stdout) != "a" {
					t.Fatalf("receive = %+v, %v", result, err)
				}
			} else if err == nil || result != nil {
				t.Fatalf("unexpected success: %+v, %v", result, err)
			}
			if got := int(polls.Load()); got != tc.polls {
				t.Fatalf("polls = %d, want %d", got, tc.polls)
			}
		})
	}
}

func TestReceiveRejectsInvalidCommand(t *testing.T) {
	const wrongStream = `<Stream Name="stdout" CommandId="other">YQ==</Stream>`
	const target = "expected"
	for _, tc := range []struct {
		name, command, body string
	}{
		{"stream", target, wrongStream},
		{"state", target, `<CommandState CommandId="other" State="Done"><ExitCode>0</ExitCode></CommandState>`},
		{"pool", "", wrongStream},
		{"pool state", "", `<CommandState CommandId="other" State="Running"/>`},
		{"unscoped stream", target, `<Stream Name="stdout">YQ==</Stream><CommandState CommandId="expected" State="Running"/>`},
		{"unscoped state", target, `<Stream Name="stdout" CommandId="expected">YQ==</Stream><CommandState State="Done"/>`},
		{"empty wrong stream", target, `<Stream Name="stdout" CommandId="other"/>`},
		{"invalid end", target, `<Stream Name="stdout" CommandId="expected" End="T"/>`},
		{"invalid unit end", target, `<Stream Name="stdout" CommandId="expected" EndUnit=""/>`},
		{"no state", target, `<CommandState CommandId="expected"><ExitCode>0</ExitCode></CommandState>`},
		{"duplicate state", target, `<CommandState CommandId="other" State="Done"/><CommandState CommandId="expected" State="Done"/>`},
		{"empty exit", target, `<CommandState CommandId="expected" State="Done"><ExitCode/></CommandState>`},
		{"duplicate exit", target, `<CommandState CommandId="expected" State="Done"><ExitCode>1</ExitCode><ExitCode>0</ExitCode></CommandState>`},
		{"mixed", target, `<Stream Name="stdout" CommandId="expected">YQ==</Stream><Stream Name="stderr" CommandId="other">Yg==</Stream>`},
		{"PSRP stderr", target, `<Stream Name="stdout" CommandId="expected">YQ==</Stream><Stream Name="stderr" CommandId="expected">Yg==</Stream><CommandState CommandId="expected" State="Done"/>`},
		{"unknown stream", "", `<Stream Name="unknown"/>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, `<Envelope xmlns="http://www.w3.org/2003/05/soap-envelope">
					<Body><ReceiveResponse xmlns="`+NsShell+`">`+tc.body+`</ReceiveResponse></Body></Envelope>`)
			}))
			defer server.Close()
			client := NewClient(server.URL, transport.NewHTTPTransport())
			result, err := client.Receive(t.Context(), dummyEPR(), tc.command)
			if err == nil || result != nil {
				t.Fatalf("unexpected command accepted: result=%v error=%v", result, err)
			}
		})
	}
}

func TestReceiveWinRSRejectsUnrequestedStreams(t *testing.T) {
	tr := transport.NewHTTPTransport()
	tr.Client().Transport = &MockTransport{RoundTripFunc: func(req *http.Request) (*http.Response, error) {
		_ = req.Body.Close()
		reply := shellAck(ActionReceiveResponse, `<ReceiveResponse xmlns="`+NsShell+`">
			<Stream Name="stdout" CommandId="cmd">YQ==</Stream><Stream Name="other" CommandId="cmd"/>
			<CommandState CommandId="cmd" State="Done"/></ReceiveResponse>`)
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(reply))}, nil
	}}
	epr := dummyEPR()
	epr.ResourceURI = ResourceURIWinRS
	c := NewClient("https://example.test/wsman", tr)
	if result, err := c.Receive(t.Context(), epr, "cmd"); err == nil || result != nil {
		t.Fatalf("accepted unrequested WinRS stream: %+v, %v", result, err)
	}
}

func TestReceiveReportsCorruptionAndPreservesOtherStreams(t *testing.T) {
	const reply = `<Envelope xmlns="http://www.w3.org/2003/05/soap-envelope">
  <Body><ReceiveResponse xmlns="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
    <Stream Name="stdout" CommandId="command-id">YQ==</Stream>
    <Stream Name="stdout" CommandId="command-id">YWJj!</Stream>
    <Stream Name="stdout" CommandId="command-id">Yg==</Stream>
    <Stream Name="stderr" CommandId="command-id">ZGlhZ25vc3RpYw==</Stream>
    <CommandState CommandId="command-id" State="Done"><ExitCode>3</ExitCode></CommandState>
  </ReceiveResponse></Body></Envelope>`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(body), ">stdout stderr</rsp:DesiredStream>") {
			t.Error("WinRS receive did not request stderr")
		}
		_, _ = io.WriteString(w, reply)
	}))
	defer server.Close()
	c := NewClient(server.URL, transport.NewHTTPTransport())
	epr := dummyEPR()
	epr.ResourceURI = ResourceURIWinRS
	res, err := c.Receive(context.Background(), epr, "command-id")
	var streamErr *StreamDecodeError
	if !errors.As(err, &streamErr) || streamErr.CommandID != "command-id" || streamErr.Stream != "stdout" {
		t.Fatalf("Receive error = %v", err)
	}
	if res == nil || string(res.Stdout) != "ab" || string(res.Stderr) != "diagnostic" || !res.Done || res.ExitCode != 3 {
		t.Fatalf("partial result = %+v", res)
	}
}

func TestWinRSShellEncodesSettingsAndCommand(t *testing.T) {
	const envName, envValue = "TEST", "<name>&value"
	const codePage, encoding, idle = "WINRS_CODEPAGE", "1252", "PT90S"
	const dir = `C:\A&B café`
	const command = "cmd.exe"
	type variable struct {
		Name  string `xml:"Name,attr"`
		Value string `xml:",chardata"`
	}
	type settings struct {
		WorkingDirectory string   `xml:"WorkingDirectory"`
		Idle             string   `xml:"IdleTimeOut"`
		InputStreams     string   `xml:"InputStreams"`
		OutputStreams    string   `xml:"OutputStreams"`
		Variable         variable `xml:"Environment>Variable"`
	}
	want := settings{
		WorkingDirectory: dir, Idle: idle, InputStreams: "stdin", OutputStreams: winRSOutputStreams,
		Variable: variable{Name: envName, Value: envValue},
	}
	args := []string{"/c", `echo "café" & more`, ""}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Timeout string   `xml:"Header>OperationTimeout"`
			Options []Option `xml:"Header>OptionSet>Option"`
			Body    struct {
				Shell       *settings `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell Shell"`
				CommandLine *struct {
					Command   string   `xml:"Command"`
					Arguments []string `xml:"Arguments"`
				} `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell CommandLine"`
			} `xml:"Body"`
		}
		if err := xml.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var reply string
		if shell := request.Body.Shell; shell != nil {
			if *shell != want || request.Timeout != "PT60S" {
				t.Errorf("shell settings = %+v", shell)
			}
			if !slices.Equal(request.Options, []Option{{Name: codePage, Value: encoding}}) {
				t.Errorf("options = %+v", request.Options)
			}
			reply = `<ResourceCreated xmlns="` + NsTransfer + `"><ReferenceParameters xmlns="` + NsAddressing + `">
			  <SelectorSet xmlns="` + NsWsman + `"><Selector Name="ShellId">shell</Selector></SelectorSet>
			</ReferenceParameters></ResourceCreated>`
		} else if cmd := request.Body.CommandLine; cmd != nil {
			if cmd.Command != command || !slices.Equal(cmd.Arguments, args) {
				t.Errorf("command settings = %+v", cmd)
			}
			reply = `<rsp:CommandResponse><rsp:CommandId>22222222-2222-2222-2222-222222222222</rsp:CommandId></rsp:CommandResponse>`
		} else {
			t.Error("missing explicit shell namespace or payload")
		}
		_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
		  xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Body>`+reply+`</s:Body></s:Envelope>`)
	}))
	defer server.Close()
	client := NewClient(server.URL, transport.NewHTTPTransport())
	options := map[string]string{codePage: encoding, "IdleTimeout": idle}
	epr, err := client.CreateWinRSShell(context.Background(), options, dir, map[string]string{envName: envValue})
	if err != nil {
		t.Fatal(err)
	}
	if epr.ResourceURI != ResourceURIWinRS {
		t.Fatalf("ResourceURI = %s", epr.ResourceURI)
	}
	if _, err := client.CommandArgs(t.Context(), epr, command, args...); err != nil {
		t.Fatal(err)
	}
}

func TestReceiveCommandState(t *testing.T) {
	for _, tc := range []struct {
		name, body  string
		done, known bool
		code        int
	}{
		{"idle", "", false, false, 0},
		{"empty stream", `<Stream Name="stdout"/>`, false, false, 0},
		{"end before done", `<Stream Name="stdout" CommandId="cmd" End="true">YQ==</Stream>`, false, false, 0},
		{"record marker", `<Stream Name="stdout" CommandId="cmd" Unit="urn:record" EndUnit="1" End="0"/>`, false, false, 0},
		{"unscoped idle stream", `<Stream Name="stdout">  &#xA;</Stream>`, false, false, 0},
		{"empty final stream", `<Stream Name="stdout" CommandId="cmd"/><CommandState CommandId="cmd" State="Done"><ExitCode>0</ExitCode></CommandState>`, true, true, 0},
		{"running", `<CommandState CommandId="cmd" State="` + NsShell + `/CommandState/Running"><ExitCode>0</ExitCode></CommandState>`, false, false, 0},
		{"pending", `<CommandState CommandId="cmd" State="Pending"><ExitCode>9</ExitCode></CommandState>`, false, false, 0},
		{"no exit", `<CommandState CommandId="cmd" State="` + NsShell + `/CommandState/Done"/>`, true, false, -1},
		{"zero exit", `<CommandState CommandId="cmd" State="Done"><ExitCode>0</ExitCode></CommandState>`, true, true, 0},
		{"negative exit", `<CommandState CommandId="cmd" State="Done"><ExitCode>-1</ExitCode></CommandState>`, true, true, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var resp receiveResponse
			if err := xml.Unmarshal([]byte(`<ReceiveResponse xmlns="`+NsShell+`">`+tc.body+`</ReceiveResponse>`), &resp); err != nil {
				t.Fatal(err)
			}
			result, err := resp.result("cmd")
			if err != nil {
				t.Fatal(err)
			}
			if code, known := result.ExitStatus(); result.Done != tc.done || known != tc.known || code != tc.code {
				t.Fatalf("command state = %+v, known=%t", result, known)
			}
		})
	}
}

func TestHTTP500SOAPFault(t *testing.T) {
	const reply = `<Envelope xmlns="http://www.w3.org/2003/05/soap-envelope">
  <Body><Fault><Code><Value>Sender</Value><Subcode><Value>x:TimedOut</Value></Subcode></Code>
  <Reason><Text>operation did not finish</Text></Reason>
  <Detail><WSManFault xmlns="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault" Code="2150858793"/></Detail>
  </Fault></Body></Envelope>`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, reply)
	}))
	defer server.Close()
	c := NewClient(server.URL, transport.NewHTTPTransport())
	var fault *Fault
	if err := c.Send(context.Background(), dummyEPR(), "command-id", "stdin", nil); !errors.As(err, &fault) ||
		fault.WSManCode != 2150858793 || !fault.IsTimeout() {
		t.Fatalf("Send error = %v", err)
	}
	res, err := c.Receive(context.Background(), dummyEPR(), "command-id")
	if err != nil || res == nil || res.Done {
		t.Fatalf("Receive on operation timeout = %+v, %v", res, err)
	}
}

func TestConnectWithResourceURIRequiresHandshakeResponse(t *testing.T) {
	const resource = "http://schemas.microsoft.com/powershell/Custom.Endpoint"
	for _, test := range []struct {
		name    string
		payload string
		want    string
	}{
		{name: "valid", payload: "<connectResponseXml xmlns='http://schemas.microsoft.com/powershell'>aGk=</connectResponseXml>", want: "hi"},
		{name: "whitespace", payload: "<connectResponseXml xmlns='http://schemas.microsoft.com/powershell'> Y 2\tF\r\n0 </connectResponseXml>", want: "cat"},
		{name: "non-XML whitespace", payload: "<connectResponseXml xmlns='http://schemas.microsoft.com/powershell'>aG&#xA0;k=</connectResponseXml>"},
		{name: "empty"},
		{name: "invalid", payload: "<connectResponseXml xmlns='http://schemas.microsoft.com/powershell'>!</connectResponseXml>"},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				request, _ := io.ReadAll(r.Body)
				if !strings.Contains(string(request), resource) {
					t.Error("Connect used a different resource URI")
				}
				_, _ = io.WriteString(w, `<Envelope xmlns="http://www.w3.org/2003/05/soap-envelope">
				  <Body><ConnectResponse xmlns="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">`+test.payload+`</ConnectResponse></Body></Envelope>`)
			}))
			defer server.Close()
			c := NewClient(server.URL, transport.NewHTTPTransport())
			data, err := c.ConnectWithResourceURI(context.Background(), "shell", "aW5pdA==", resource)
			if string(data) != test.want || (err != nil) != (test.want == "") {
				t.Fatalf("Connect response = %q, %v", data, err)
			}
		})
	}
}
