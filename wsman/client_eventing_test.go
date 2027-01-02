package wsman

import (
	"context"
	"encoding/xml"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/smnsjas/go-psrp/wsman/transport"
)

// MockTransport allows mocking round-trip responses
type MockTransport struct {
	RoundTripFunc func(req *http.Request) (*http.Response, error)
}

func (m *MockTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return m.RoundTripFunc(req)
}

func TestClient_Subscribe(t *testing.T) {
	// 1. Setup Mock Transport
	mock := &MockTransport{
		RoundTripFunc: func(req *http.Request) (*http.Response, error) {
			// Verify Request
			body, _ := io.ReadAll(req.Body)
			bodyStr := string(body)

			if !strings.Contains(bodyStr, "http://schemas.xmlsoap.org/ws/2004/08/eventing/Subscribe") {
				t.Errorf("Expected Subscribe action, got body: %s", bodyStr)
			}
			if !strings.Contains(bodyStr, "SELECT * FROM Win32_Process") {
				t.Errorf("Expected filter query")
			}
			if strings.Contains(bodyStr, "WSMAN_CMDSHELL_OPTION_KEEPALIVE") {
				t.Error("unexpected shell Receive option on Subscribe")
			}
			var request struct {
				Resource  string    `xml:"Header>ResourceURI"`
				Options   *struct{} `xml:"Header>OptionSet"`
				Subscribe struct {
					Delivery struct {
						Mode     string    `xml:"Mode,attr"`
						NotifyTo *struct{} `xml:"NotifyTo"`
					} `xml:"http://schemas.xmlsoap.org/ws/2004/08/eventing Delivery"`
					Filter Filter `xml:"http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd Filter"`
				} `xml:"Body>Subscribe"`
			}
			if err := xml.Unmarshal(body, &request); err != nil {
				return nil, err
			}
			if request.Resource != "http://resource" || request.Options != nil || request.Subscribe.Delivery.Mode != DeliveryModePull ||
				request.Subscribe.Delivery.NotifyTo != nil || request.Subscribe.Filter.Dialect != "http://schemas.microsoft.com/wbem/wsman/1/WQL" {
				t.Errorf("unexpected WMI pull subscription: %+v", request)
			}

			// Return Success Response
			respXML := `
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:wse="http://schemas.xmlsoap.org/ws/2004/08/eventing">
  <s:Header>
    <a:Action>http://schemas.xmlsoap.org/ws/2004/08/eventing/SubscribeResponse</a:Action>
  </s:Header>
  <s:Body>
    <wse:SubscribeResponse>
      <wse:SubscriptionManager>
        <a:Address>http://server:5985/wsman/SubscriptionManager</a:Address>
        <a:ReferenceParameters>
          <w:Identifier xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd">uuid:1234-5678</w:Identifier>
        </a:ReferenceParameters>
      </wse:SubscriptionManager>
      <n:EnumerationContext xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration">ctx-7890</n:EnumerationContext>
      <wse:Expires>PT10M</wse:Expires>
    </wse:SubscribeResponse>
  </s:Body>
</s:Envelope>`
			return &http.Response{
				StatusCode: 200,
				Body:       io.NopCloser(strings.NewReader(respXML)),
				Header:     make(http.Header),
			}, nil
		},
	}

	client := NewClient("http://server:5985/wsman", nil)
	tr := transport.NewHTTPTransport()
	tr.Client().Transport = mock
	client.transport = tr

	// 2. Execute
	sub, err := client.Subscribe(context.Background(), "http://resource", "SELECT * FROM Win32_Process")

	// 3. Verify
	if err != nil {
		t.Fatalf("Subscribe failed: %v", err)
	}
	if sub.EnumerationContext != "ctx-7890" {
		t.Errorf("Expected enum context 'ctx-7890', got %s", sub.EnumerationContext)
	}
}

func TestEventResponseNamespaces(t *testing.T) {
	const good = `<e:SubscribeResponse><e:SubscriptionManager><a:Address>urn:manager</a:Address></e:SubscriptionManager>
		<n:EnumerationContext>ctx</n:EnumerationContext></e:SubscribeResponse>`
	tr := transport.NewHTTPTransport()
	c := NewClient("https://example.test/wsman", tr)
	var response string
	tr.Client().Transport = &MockTransport{RoundTripFunc: func(req *http.Request) (*http.Response, error) {
		_ = req.Body.Close()
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(response))}, nil
	}}
	for _, ns := range []string{NsEventing, NsAddressing, NsEnumeration} {
		response = `<Envelope xmlns="` + NsSoap + `" xmlns:e="` + NsEventing + `" xmlns:a="` + NsAddressing + `" xmlns:n="` + NsEnumeration + `">
			<Body>` + good + `</Body></Envelope>`
		response = strings.Replace(response, ns, "urn:unrelated", 1)
		if sub, err := c.Subscribe(t.Context(), "urn:source", "SELECT *"); err == nil || sub != nil {
			t.Errorf("accepted unrelated namespace for %s", ns)
		}
	}
	response = shellAck(ActionPullResponse, `<PullResponse xmlns="urn:wrong"/>`)
	if result, err := c.Pull(t.Context(), "urn:source", "ctx", 1); err == nil || result != nil {
		t.Fatal("accepted foreign PullResponse")
	}
}

func TestClient_Pull_Success(t *testing.T) {
	mock := &MockTransport{
		RoundTripFunc: func(req *http.Request) (*http.Response, error) {
			// Verify Action is Pull
			body, _ := io.ReadAll(req.Body)
			if !strings.Contains(string(body), "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Pull") {
				t.Error("Expected Pull action")
			}
			for _, field := range []string{"<wsen:MaxElements>10</wsen:MaxElements>", "<wsen:MaxTime>PT5S</wsen:MaxTime>", "<w:OperationTimeout>PT20S</w:OperationTimeout>"} {
				if !strings.Contains(string(body), field) {
					t.Errorf("missing %s in legacy Pull request", field)
				}
			}

			// Return Events
			respXML := `
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsen="http://schemas.xmlsoap.org/ws/2004/09/enumeration">
  <s:Body>
    <wsen:PullResponse>
      <wsen:EnumerationContext>ctx-new</wsen:EnumerationContext>
      <wsen:Items>
        <EventA>DataA</EventA>
        <EventB>DataB</EventB>
      </wsen:Items>
    </wsen:PullResponse>
  </s:Body>
</s:Envelope>`
			return &http.Response{
				StatusCode: 200,
				Body:       io.NopCloser(strings.NewReader(respXML)),
			}, nil
		},
	}

	client := NewClient("http://server:5985/wsman", nil)
	tr := transport.NewHTTPTransport()
	tr.Client().Transport = mock
	client.transport = tr

	resp, err := client.Pull(context.Background(), "http://resource", "ctx-old", 10)
	if err != nil {
		t.Fatalf("Pull failed: %v", err)
	}

	if resp.EnumerationContext != "ctx-new" {
		t.Errorf("Expected new context 'ctx-new'")
	}
	// Check pure raw XML content
	raw := string(resp.Items.Raw)
	// Trimming spaces might be needed depending on unmarshal behavior, but let's check basic containment
	if !strings.Contains(raw, "<EventA>DataA</EventA>") {
		t.Errorf("Items.Raw missing EventA, got: %s", raw)
	}
}

func TestPullRejectsInvalidLimitsBeforeSending(t *testing.T) {
	c := NewClient("", nil)
	if _, err := c.PullWithOptions(t.Context(), "", "", PullOptions{MaxElements: -1}); err == nil {
		t.Fatal("accepted negative max elements")
	}
	if strconv.IntSize > 32 {
		limit := uint32(math.MaxUint32)
		if err := (PullOptions{MaxElements: int(limit)}).Validate(); err != nil {
			t.Fatalf("rejected maximum batch size: %v", err)
		}
		if _, err := c.PullWithOptions(t.Context(), "", "", PullOptions{MaxElements: int(limit) + 1}); err == nil {
			t.Fatal("accepted batch size above the unsigned 32-bit limit")
		}
	}
}

func TestClient_Unsubscribe(t *testing.T) {
	mock := &MockTransport{
		RoundTripFunc: func(req *http.Request) (*http.Response, error) {
			body, _ := io.ReadAll(req.Body)
			if !strings.Contains(string(body), "Unsubscribe") {
				t.Error("Expected Unsubscribe action")
			}
			// Verify Selectors
			if !strings.Contains(string(body), "uuid:subscription-id") {
				t.Error("Expected SubscriptionId selector")
			}

			return &http.Response{
				StatusCode: 200,
				Body:       io.NopCloser(strings.NewReader("")), // Empty body OK for Unsubscribe response usually
			}, nil
		},
	}

	client := NewClient("http://server:5985/wsman", nil)
	tr := transport.NewHTTPTransport()
	tr.Client().Transport = mock
	client.transport = tr

	sub := &Subscription{
		Manager: &EndpointReference{
			Address: "http://manager",
			Selectors: []Selector{
				{Name: "SubscriptionId", Value: "uuid:subscription-id"},
			},
		},
	}

	err := client.Unsubscribe(context.Background(), sub)
	if err != nil {
		t.Fatalf("Unsubscribe failed: %v", err)
	}
}
