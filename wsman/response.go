package wsman

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// XML 1.0 section 4.3.3 requires a byte order mark for UTF-16. Keep the
// usual UTF-8 path zero-copy and convert only after checking the wire size.
func responseDecoder(data []byte) (*xml.Decoder, error) {
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(data, []byte{0xff, 0xfe}):
		order = binary.LittleEndian
	case bytes.HasPrefix(data, []byte{0xfe, 0xff}):
		order = binary.BigEndian
	default:
		return xml.NewDecoder(bytes.NewReader(data)), nil
	}

	data = data[2:]
	if len(data)%2 != 0 {
		return nil, errors.New("odd byte count in UTF-16 SOAP response")
	}
	buf := make([]byte, 0, len(data)/2)
	for len(data) > 0 {
		r := rune(order.Uint16(data))
		data = data[2:]
		if utf16.IsSurrogate(r) {
			if len(data) < 2 {
				return nil, errors.New("truncated UTF-16 surrogate pair")
			}
			r = utf16.DecodeRune(r, rune(order.Uint16(data)))
			if r == utf8.RuneError {
				return nil, errors.New("invalid UTF-16 surrogate pair")
			}
			data = data[2:]
		}
		buf = utf8.AppendRune(buf, r)
	}
	d := xml.NewDecoder(bytes.NewReader(buf))
	d.CharsetReader = func(charset string, input io.Reader) (io.Reader, error) {
		// The BOM determined the byte order and we already converted the text.
		if !strings.EqualFold(charset, "UTF-16") {
			return nil, errors.New("unexpected encoding in UTF-16 SOAP response")
		}
		return input, nil
	}
	return d, nil
}

type responseHeader struct {
	Actions   []string `xml:"http://schemas.xmlsoap.org/ws/2004/08/addressing Action"`
	RelatesTo []struct {
		Relationship string `xml:"RelationshipType,attr"`
		ID           string `xml:",chardata"`
	} `xml:"http://schemas.xmlsoap.org/ws/2004/08/addressing RelatesTo"`
}

// Check explicit replies, including faults, before interpreting a response
// as the result of this request.
func (h *responseHeader) validate(req *Header, body *responseBody) error {
	for _, rel := range h.RelatesTo {
		// WS-Addressing 2004/08 defaults RelationshipType to wsa:Reply.
		kind := strings.TrimSpace(rel.Relationship)
		if kind != "" && kind != "Reply" && !strings.HasSuffix(kind, ":Reply") {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(rel.ID), req.MessageID) {
			return errors.New("WS-Addressing RelatesTo does not match the request message ID")
		}
	}
	if len(h.Actions) > 1 {
		return errors.New("duplicate WS-Addressing Action")
	}
	// Faults have their own action URIs.
	if body.fault != nil {
		return nil
	}
	// These responses have no required body element to identify the operation.
	// Only Delete permits optional resource data (MS-WSMV 2.2.2.3, 3.1.4.15–16).
	switch req.Action.Value {
	case ActionDisconnect, ActionReconnect:
		if body.hasPayload {
			return errors.New("unexpected payload in shell acknowledgment")
		}
		fallthrough
	case ActionDelete:
		if len(h.Actions) == 0 {
			return errors.New("missing WS-Addressing Action in shell acknowledgment")
		}
	}
	if len(h.Actions) == 1 {
		action, ok := strings.CutSuffix(strings.TrimSpace(h.Actions[0]), "Response")
		if !ok || action != req.Action.Value {
			return errors.New("WS-Addressing Action does not match the request")
		}
	}
	return nil
}

func decodeSOAPResponse(data []byte, req *Header, expected xml.Name, out any) (*Fault, error) {
	if (req == nil || req.Action.Value == ActionUnsubscribe) && len(bytes.TrimSpace(data)) == 0 {
		return nil, nil
	}
	env := struct {
		XMLName xml.Name       `xml:"http://www.w3.org/2003/05/soap-envelope Envelope"`
		Header  responseHeader `xml:"http://www.w3.org/2003/05/soap-envelope Header"`
		Body    *responseBody  `xml:"http://www.w3.org/2003/05/soap-envelope Body"`
	}{Body: &responseBody{expected: expected, out: out}}
	d, err := responseDecoder(data)
	if err != nil {
		return nil, err
	}
	if err := d.Decode(&env); err != nil {
		return nil, fmt.Errorf("decode SOAP response: %w", err)
	}
	if err := checkEnvelopeEnd(d); err != nil {
		return nil, err
	}
	if req != nil {
		if err := env.Header.validate(req, env.Body); err != nil {
			return nil, err
		}
	}
	if !env.Body.decoded {
		return nil, errors.New("missing SOAP response body")
	}
	if out != nil && !env.Body.matched && env.Body.fault == nil {
		return nil, fmt.Errorf("missing SOAP %s response", expected.Local)
	}
	return env.Body.fault, nil
}

func checkEnvelopeEnd(d *xml.Decoder) error {
	for {
		token, err := d.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("decode SOAP response: %w", err)
		}
		switch value := token.(type) {
		case xml.Comment, xml.ProcInst:
			continue
		case xml.CharData:
			if len(bytes.TrimSpace(value)) == 0 {
				continue
			}
		}
		return errors.New("trailing data in SOAP response")
	}
}

type responseBody struct {
	expected   xml.Name
	out        any
	fault      *Fault
	decoded    bool
	matched    bool
	hasPayload bool
}

func (b *responseBody) UnmarshalXML(d *xml.Decoder, _ xml.StartElement) error {
	if b.decoded {
		return errors.New("duplicate SOAP response body")
	}
	b.decoded = true
	for {
		token, err := d.Token()
		if err != nil {
			return err
		}
		switch elem := token.(type) {
		case xml.StartElement:
			if err := b.decodeChild(d, &elem); err != nil {
				return err
			}
		case xml.CharData:
			if len(bytes.TrimSpace(elem)) != 0 {
				return errors.New("unexpected text in SOAP response body")
			}
		case xml.EndElement:
			return nil
		}
	}
}

func (b *responseBody) decodeChild(d *xml.Decoder, elem *xml.StartElement) error {
	// SOAP 1.2 section 5.4 requires a Fault to be the only body child.
	isFault := elem.Name == (xml.Name{Space: NsSoap, Local: "Fault"})
	if b.fault != nil || (isFault && b.hasPayload) {
		return errors.New("SOAP fault must be the only body element")
	}
	b.hasPayload = true
	if isFault {
		var err error
		b.fault, err = decodeFault(d, elem)
		return err
	}
	if b.out == nil || elem.Name != b.expected {
		return d.Skip()
	}
	if b.matched {
		return fmt.Errorf("duplicate SOAP %s response", elem.Name.Local)
	}
	b.matched = true
	return d.DecodeElement(b.out, elem)
}
