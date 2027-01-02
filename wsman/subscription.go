package wsman

import (
	"cmp"
	"encoding/xml"
	"strings"
)

// MarshalXML keeps quotes literal in element text. WinRM's WMI provider can
// reject the equivalent numeric references emitted by encoding/xml. Escape
// the whole query first so user-supplied markup and entity text stay inert.
func (f Filter) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	text := xmlText(f.Query)
	text = strings.ReplaceAll(text, "&#34;", `"`)
	text = strings.ReplaceAll(text, "&#39;", "'")
	return e.EncodeElement(struct {
		Dialect string `xml:"Dialect,attr"`
		Text    string `xml:",innerxml"`
	}{f.Dialect, text}, start)
}

// A subscription manager can carry address headers in either of the two
// WS-Addressing 2004 reference containers. Only copy known, typed fields.
type managerReferences struct {
	ResourceURI string     `xml:"http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd ResourceURI"`
	Selectors   []Selector `xml:"http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd SelectorSet>Selector"`
	Identifier  struct {
		XMLName xml.Name
		Value   string `xml:",chardata"`
	} `xml:"Identifier"`
}

type managerReply struct {
	Address    string            `xml:"http://schemas.xmlsoap.org/ws/2004/08/addressing Address"`
	Parameters managerReferences `xml:"http://schemas.xmlsoap.org/ws/2004/08/addressing ReferenceParameters"`
	Properties managerReferences `xml:"http://schemas.xmlsoap.org/ws/2004/08/addressing ReferenceProperties"`
}

func (m managerReply) subscription(source string) *Subscription {
	p, q := m.Parameters, m.Properties
	// The manager may supply only an Identifier. In that case the source
	// resource is still the only known WS-Man resource for this subscription.
	manager := &EndpointReference{
		Address:     strings.TrimSpace(m.Address),
		ResourceURI: cmp.Or(strings.TrimSpace(p.ResourceURI), strings.TrimSpace(q.ResourceURI), source),
		Selectors:   append(q.Selectors, p.Selectors...),
	}
	sub := &Subscription{Manager: manager}
	for _, r := range []managerReferences{p, q} {
		id := r.Identifier
		if (id.XMLName.Space == NsEventing || id.XMLName.Space == NsWsman) && strings.TrimSpace(id.Value) != "" {
			sub.SubscriptionID = strings.TrimSpace(id.Value)
			sub.IdentifierNamespace = id.XMLName.Space
			return sub
		}
	}
	for _, s := range manager.Selectors {
		if strings.EqualFold(s.Name, "SubscriptionId") || strings.EqualFold(s.Name, "Identifier") {
			sub.SubscriptionID = s.Value
			break
		}
	}
	return sub
}
