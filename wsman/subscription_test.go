package wsman

import (
	"encoding/xml"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/smnsjas/go-psrp/wsman/transport"
)

func TestSubscribeLiteralQuotes(t *testing.T) {
	const dialect = `d"&z`
	const query = `SELECT * FROM __InstanceModificationEvent WHERE TargetInstance ISA "Win32_LocalTime" AND Name = 'A&B' AND Value < 20 AND Other = '&#34;</w:Filter>]]>'`
	body, err := xml.Marshal(Subscribe{Wse: NsEventing, Filter: Filter{Dialect: dialect, Query: query}})
	if err != nil {
		t.Fatal(err)
	}
	s := string(body)
	for _, part := range []string{`ISA "Win32_LocalTime"`, `Name = 'A&amp;B'`, `Value &lt; 20`, `&amp;#34;&lt;/w:Filter&gt;`, `Dialect="d&#34;&amp;z"`} {
		if !strings.Contains(s, part) {
			t.Errorf("missing %s in %s", part, s)
		}
	}
	var got struct {
		Filter Filter `xml:"Filter"`
	}
	if err := xml.Unmarshal(body, &got); err != nil || got.Filter.Query != query || got.Filter.Dialect != dialect {
		t.Fatalf("error %v, decoded %#v", err, got)
	}
}

type unsubscribeHeaders struct {
	To       string `xml:"To"`
	Resource string `xml:"ResourceURI"`
	Selector string `xml:"SelectorSet>Selector"`
	ID       struct {
		XMLName xml.Name
		Value   string `xml:",chardata"`
	} `xml:"Identifier"`
}

func TestSubscriptionManagerRouting(t *testing.T) {
	const endpoint = "https://alias.example/wsman"
	const source = "http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/*"
	const manager = "https://manager.example/wsman"
	const selector = `<w:SelectorSet><w:Selector Name="SubscriptionId">ref&amp;1</w:Selector></w:SelectorSet>`
	const eventValue, refValue = "event&1", "ref&1"
	const eventID = `<e:Identifier>event&amp;1</e:Identifier>`
	for _, tc := range []struct{ name, refs, uri, id, space, sel string }{
		{"address only", "", source, "", "", ""},
		{"identifier only", `<a:ReferenceParameters>` + eventID + `</a:ReferenceParameters>`, source, eventValue, NsEventing, ""},
		{"properties", `<a:ReferenceProperties><w:ResourceURI> urn:override </w:ResourceURI>` + eventID + `</a:ReferenceProperties>`, "urn:override", eventValue, NsEventing, ""},
		{"selectors", `<a:ReferenceParameters><w:ResourceURI>urn:different</w:ResourceURI>` + selector + `</a:ReferenceParameters>`, "urn:different", refValue, "", refValue},
		{"split", `<a:ReferenceProperties>` + eventID + `</a:ReferenceProperties><a:ReferenceParameters><w:ResourceURI>  </w:ResourceURI>` + selector + `</a:ReferenceParameters>`, source, eventValue, NsEventing, refValue},
		{"wsman identifier", `<a:ReferenceParameters><w:Identifier>id</w:Identifier></a:ReferenceParameters>`, source, "id", NsWsman, ""},
		{"unknown identifier", `<a:ReferenceParameters><x:Identifier xmlns:x="urn:unknown">ignore</x:Identifier></a:ReferenceParameters>`, source, "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests := 0
			var msg struct {
				Header unsubscribeHeaders `xml:"Header"`
			}
			tr := transport.NewHTTPTransport()
			tr.Client().Transport = &MockTransport{RoundTripFunc: func(req *http.Request) (*http.Response, error) {
				requests++
				if req.URL.String() != endpoint {
					t.Errorf("HTTP destination changed: %s", req.URL)
				}
				b, err := io.ReadAll(req.Body)
				if err != nil {
					return nil, err
				}
				reply := ""
				switch requests {
				case 1:
					reply = `<s:Envelope xmlns:s="` + NsSoap + `" xmlns:e="` + NsEventing + `" xmlns:w="` + NsWsman + `" xmlns:a="` + NsAddressing + `"><s:Body>
      <e:SubscribeResponse><e:SubscriptionManager><a:Address>` + manager + `</a:Address>` + tc.refs + `</e:SubscriptionManager>
      <EnumerationContext xmlns="` + NsEnumeration + `">ctx</EnumerationContext></e:SubscribeResponse></s:Body></s:Envelope>`
				case 2:
					if !strings.Contains(string(b), ActionUnsubscribe) {
						t.Error("expected Unsubscribe")
					}
					if err := xml.Unmarshal(b, &msg); err != nil {
						return nil, err
					}
				default:
					t.Error("unexpected request")
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(reply)), Header: make(http.Header)}, nil
			}}
			c := NewClient(endpoint, tr)
			defer func() {
				if err := c.Close(); err != nil {
					t.Error(err)
				}
			}()
			sub, err := c.Subscribe(t.Context(), source, `SELECT * FROM __InstanceModificationEvent WHERE TargetInstance ISA "Win32_LocalTime"`)
			if err != nil {
				t.Fatal(err)
			}
			if err := c.Unsubscribe(t.Context(), sub); err != nil {
				t.Fatal(err)
			}
			want := unsubscribeHeaders{To: manager, Resource: tc.uri, Selector: tc.sel}
			if tc.space != "" {
				want.ID.XMLName = xml.Name{Space: tc.space, Local: "Identifier"}
				want.ID.Value = tc.id
			}
			if requests != 2 || sub.SubscriptionID != tc.id || msg.Header != want {
				t.Fatalf("requests %d, subscription %q, headers %+v, want %q, %+v", requests, sub.SubscriptionID, msg.Header, tc.id, want)
			}
		})
	}
}
