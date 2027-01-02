package wsman

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/smnsjas/go-psrp/wsman/transport"
)

const (
	testSenderFaultCode         = "s:Sender"
	testInvalidSelectorsSubcode = "w:InvalidSelectors"
)

// TestParseFault verifies SOAP fault parsing.
func TestParseFault(t *testing.T) {
	faultXML := `<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing">
  <s:Body>
    <s:Fault>
      <s:Code>
        <s:Value>s:Sender</s:Value>
        <s:Subcode>
          <s:Value>w:InvalidSelectors</s:Value>
        </s:Subcode>
      </s:Code>
      <s:Reason>
        <s:Text xml:lang="en-US">The specified shell was not found.</s:Text>
      </s:Reason>
      <s:Detail>
        <p:WSManFault xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd" 
                      Code="2150858843" Machine="SERVER01">
          <p:Message>Shell not found</p:Message>
        </p:WSManFault>
      </s:Detail>
    </s:Fault>
  </s:Body>
</s:Envelope>`

	fault, err := ParseFault([]byte(faultXML))
	if err != nil {
		t.Fatalf("ParseFault failed: %v", err)
	}

	if fault.Code != testSenderFaultCode {
		t.Errorf("Code = %q, want %q", fault.Code, testSenderFaultCode)
	}

	if fault.Subcode != testInvalidSelectorsSubcode {
		t.Errorf("Subcode = %q, want %q", fault.Subcode, testInvalidSelectorsSubcode)
	}

	if !strings.Contains(fault.Reason, "shell was not found") {
		t.Errorf("Reason = %q, want to contain 'shell was not found'", fault.Reason)
	}

	if fault.WSManCode != 2150858843 {
		t.Errorf("WSManCode = %d, want %d", fault.WSManCode, 2150858843)
	}
}

func TestServiceFaultDetails(t *testing.T) {
	const detail = "http://schemas.dmtf.org/wbem/wsman/1/wsman/faultDetail/InvalidValue"
	const provider = "provider description"
	const internal = "InternalError"
	tr := transport.NewHTTPTransport()
	c := NewClient("https://example.test/wsman", tr)
	for _, tc := range []struct {
		name, subcode string
		request       func(context.Context) error
	}{
		{"shell quota", "QuotaLimit", func(ctx context.Context) error { _, err := c.Create(ctx, nil, ""); return err }},
		{"invalid shell XML", "SchemaValidationError", func(ctx context.Context) error { _, err := c.CreateWinRSShell(ctx, nil, "", nil); return err }},
		{"enumeration limit", internal, func(ctx context.Context) error { _, err := c.Enumerate(ctx); return err }},
		{"disconnected shell", internal, func(ctx context.Context) error { _, err := c.Receive(ctx, dummyEPR(), ""); return err }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := `<Envelope xmlns="` + NsSoap + `" xmlns:w="` + NsWsman + `"
				xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault">
				<Body><Fault><Code><Value>Receiver</Value><Subcode><Value>w:` + tc.subcode + `</Value></Subcode></Code>
				<Reason><Text>Operation rejected</Text></Reason>
				<Detail><w:FaultDetail> ` + detail + ` </w:FaultDetail>
				<f:WSManFault Code="32768" Machine="node"><f:Message>
					<f:ProviderFault><f:WSManFault Code="2150858793"><f:Message>` + provider + `</f:Message></f:WSManFault></f:ProviderFault>
				</f:Message></f:WSManFault></Detail></Fault></Body></Envelope>`
			attempts := 0
			tr.Client().Transport = &MockTransport{RoundTripFunc: func(req *http.Request) (*http.Response, error) {
				_ = req.Body.Close()
				attempts++
				return &http.Response{StatusCode: http.StatusInternalServerError, Body: io.NopCloser(strings.NewReader(body))}, nil
			}}
			err := tc.request(t.Context())
			var fault *Fault
			if attempts != 1 || !errors.As(err, &fault) || !fault.subcodeIs(tc.subcode) || fault.IsTimeout() {
				t.Fatalf("attempts = %d, error = %v", attempts, err)
			}
			if fault.WSManCode != 32768 || fault.Message != provider || fault.Detail != detail {
				t.Errorf("fault = %+v", *fault)
			}
			if strings.Contains(err.Error(), detail) || strings.Contains(err.Error(), provider) {
				t.Error("fault detail leaked into the error string")
			}
		})
	}
}

// TestParseFault_NotAFault verifies non-fault responses return nil.
func TestParseFault_NotAFault(t *testing.T) {
	normalXML := `<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Body>
    <rsp:Shell xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
      <rsp:ShellId>test-id</rsp:ShellId>
    </rsp:Shell>
  </s:Body>
</s:Envelope>`

	fault, err := ParseFault([]byte(normalXML))
	if err != nil {
		t.Fatalf("ParseFault failed: %v", err)
	}

	if fault != nil {
		t.Errorf("expected nil fault for normal response, got %+v", fault)
	}
}

func TestRejectMixedSOAPFault(t *testing.T) {
	const fault = `<Fault><Code><Value>Receiver</Value></Code><Reason><Text>error</Text></Reason></Fault>`
	const response = `<rsp:ReceiveResponse xmlns:rsp="` + NsShell + `"/>`
	for _, body := range []string{fault + response, response + fault} {
		if _, err := ParseFault([]byte(`<Envelope xmlns="` + NsSoap + `"><Body>` + body + `</Body></Envelope>`)); err == nil {
			t.Error("accepted fault alongside a response")
		}
	}
}

func TestReceiveTimeoutFault(t *testing.T) {
	const timedOut = "w:TimedOut"
	for _, tc := range []struct {
		fault Fault
		want  bool
	}{
		{Fault{WSManCode: 2150858793}, true},
		{Fault{WSManCode: -2144108503}, true},
		{Fault{Subcode: timedOut}, true},
		{Fault{WSManCode: 5, Subcode: timedOut}, false},
	} {
		if tc.fault.IsTimeout() != tc.want {
			t.Errorf("unexpected timeout classification for %v", &tc.fault)
		}
	}
}

func TestUTF16Response(t *testing.T) {
	const message = "Time exceeded Ω 🕐"
	const envelope = `<?xml version="1.0" encoding="UTF-16"?>
		<Envelope xmlns="` + NsSoap + `"><Body><Fault>
		<Code><Value>Receiver</Value></Code><Reason><Text>` + message + `</Text></Reason>
		</Fault></Body></Envelope>`
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		data, err := binary.Append(nil, order, utf16.Encode([]rune("\ufeff"+envelope)))
		if err != nil {
			t.Fatal(err)
		}
		fault, err := ParseFault(data)
		if err != nil || fault == nil || fault.Reason != message {
			t.Errorf("%v: fault = %v, err = %v", order, fault, err)
		}
	}
	for _, data := range [][]byte{{0xff, 0xfe, 0}, {0xfe, 0xff, 0xd8, 0}, {0xff, 0xfe, 0, 0xdc, '<', 0}} {
		if _, err := ParseFault(data); err == nil {
			t.Error("invalid UTF-16 accepted")
		}
	}
}

// TestFault_Error verifies the Fault error interface.
func TestFault_Error(t *testing.T) {
	fault := &Fault{
		Code:    testSenderFaultCode,
		Subcode: testInvalidSelectorsSubcode,
		Reason:  "Shell not found",
	}

	errStr := fault.Error()

	if !strings.Contains(errStr, testSenderFaultCode) {
		t.Errorf("error message should contain code")
	}
	if !strings.Contains(errStr, "Shell not found") {
		t.Errorf("error message should contain reason")
	}
}

// TestIsFault verifies fault detection helper.
func TestIsFault(t *testing.T) {
	fault := &Fault{Code: "test"}
	err := error(fault)

	if !IsFault(err) {
		t.Error("IsFault should return true for Fault error")
	}

	otherErr := errors.New("other error")
	if IsFault(otherErr) {
		t.Error("IsFault should return false for non-Fault error")
	}
}

// TestFault_IsAccessDenied verifies access denied detection.
func TestFault_IsAccessDenied(t *testing.T) {
	tests := []struct {
		name     string
		fault    *Fault
		expected bool
	}{
		{
			name:     "access denied by subcode",
			fault:    &Fault{Subcode: "w:AccessDenied"},
			expected: true,
		},
		{
			name:     "access denied by WSMan code",
			fault:    &Fault{WSManCode: 5}, // ERROR_ACCESS_DENIED
			expected: true,
		},
		{
			name:     "not access denied",
			fault:    &Fault{Code: testSenderFaultCode},
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.fault.IsAccessDenied(); got != tt.expected {
				t.Errorf("IsAccessDenied() = %v, want %v", got, tt.expected)
			}
		})
	}
}
