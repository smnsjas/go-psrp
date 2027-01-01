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

func decodeSOAPResponse(data []byte, expected xml.Name, out any) (*Fault, error) {
	if len(bytes.TrimSpace(data)) == 0 && out == nil {
		return nil, nil
	}
	env := struct {
		XMLName xml.Name      `xml:"http://www.w3.org/2003/05/soap-envelope Envelope"`
		Body    *responseBody `xml:"http://www.w3.org/2003/05/soap-envelope Body"`
	}{Body: &responseBody{expected: expected, out: out}}
	d, err := responseDecoder(data)
	if err != nil {
		return nil, err
	}
	if err := d.Decode(&env); err != nil {
		return nil, fmt.Errorf("decode SOAP response: %w", err)
	}
	for {
		token, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("decode SOAP response: %w", err)
		}
		switch value := token.(type) {
		case xml.Comment, xml.ProcInst:
			continue
		case xml.CharData:
			if len(bytes.TrimSpace(value)) == 0 {
				continue
			}
		}
		return nil, errors.New("trailing data in SOAP response")
	}
	if !env.Body.decoded {
		return nil, errors.New("missing SOAP response body")
	}
	if out != nil && !env.Body.matched && env.Body.fault == nil {
		return nil, fmt.Errorf("missing SOAP %s response", expected.Local)
	}
	return env.Body.fault, nil
}

type responseBody struct {
	expected xml.Name
	out      any
	fault    *Fault
	decoded  bool
	matched  bool
}

func (b *responseBody) matches(name xml.Name) bool {
	return b.out != nil && name.Local == b.expected.Local &&
		(b.expected.Space == "" || name.Space == b.expected.Space)
}

func (b *responseBody) UnmarshalXML(d *xml.Decoder, _ xml.StartElement) error {
	if b.decoded {
		return errors.New("duplicate SOAP response body")
	}
	b.decoded = true
	hasPayload := false
	for {
		token, err := d.Token()
		if err != nil {
			return err
		}
		switch elem := token.(type) {
		case xml.StartElement:
			// SOAP 1.2 section 5.4 requires a Fault to be the only body child.
			isFault := elem.Name == (xml.Name{Space: NsSoap, Local: "Fault"})
			if b.fault != nil || (isFault && hasPayload) {
				return errors.New("SOAP fault must be the only body element")
			}
			hasPayload = true
			switch {
			case isFault:
				b.fault, err = decodeFault(d, &elem)
			case b.matches(elem.Name):
				if b.matched {
					return fmt.Errorf("duplicate SOAP %s response", elem.Name.Local)
				}
				b.matched = true
				err = d.DecodeElement(b.out, &elem)
			default:
				err = d.Skip()
			}
			if err != nil {
				return err
			}
		case xml.EndElement:
			return nil
		}
	}
}
