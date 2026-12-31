package auth

import (
	"bytes"
	"errors"
	"strconv"
	"strings"

	"github.com/smnsjas/go-psrp/wsman/transport"
)

const (
	winrmBoundary         = "Encrypted Boundary"
	winrmProtocol         = "application/HTTP-SPNEGO-session-encrypted"
	winrmKerberosProtocol = "application/HTTP-Kerberos-session-encrypted"
	soapUTF16             = "application/soap+xml;charset=UTF-16"
)

// MS-WSMV 2.2.9.1 requires tab-prefixed headers and no blank line
// before the binary data. A standard MIME writer adds an extra CRLF.
func wrapWinRMMultipart(encrypted []byte, originalLen int, protocol string) ([]byte, string) {
	const (
		start    = "--" + winrmBoundary + "\r\n\tContent-Type: "
		original = "\r\n\tOriginalContent: type=" + transport.ContentTypeSOAP + ";Length="
		binary   = "\r\n--" + winrmBoundary + "\r\n\tContent-Type: application/octet-stream\r\n"
		end      = "--" + winrmBoundary + "--\r\n"
	)
	// Ten decimal digits cover any supported envelope length.
	body := make([]byte, 0, len(start+original+binary+end)+len(protocol)+10+len(encrypted))
	body = append(body, start...)
	body = append(body, protocol...)
	body = append(body, original...)
	body = strconv.AppendInt(body, int64(originalLen), 10)
	body = append(body, binary...)
	body = append(body, encrypted...)
	body = append(body, end...)
	return body, "multipart/encrypted;protocol=\"" + protocol + "\";boundary=\"" + winrmBoundary + "\""
}

type encryptedMessage struct {
	payload     []byte
	contentType string
	length      int
}

func unwrapWinRMMultipart(body []byte, protocol string) (encryptedMessage, error) {
	var msg encryptedMessage
	// Bound the header scan independently of the binary payload.
	headerLen := min(len(body), 64<<10)
	header := body[:headerLen]
	opening, header, ok := bytes.Cut(header, []byte("\r\n"))
	if !ok || !isWinRMBoundary(opening) {
		return msg, errors.New("encrypted WinRM response is missing its opening boundary")
	}
	first, header, _ := bytes.Cut(header, []byte("\r\n"))
	second, header, _ := bytes.Cut(header, []byte("\r\n"))
	boundary, header, ok := bytes.Cut(header, []byte("\r\n"))
	if !ok || !isWinRMBoundary(boundary) {
		return msg, errors.New("invalid encrypted WinRM metadata part")
	}
	if err := msg.parseMetadata(bytes.TrimSpace(first), bytes.TrimSpace(second), protocol); err != nil {
		return msg, err
	}
	line, rest, ok := bytes.Cut(header, []byte("\r\n"))
	if !ok || string(bytes.TrimSpace(line)) != "Content-Type: application/octet-stream" {
		return msg, errors.New("invalid encrypted WinRM binary part header")
	}

	// Do not trim the payload. Both ends can contain literal CRLF bytes.
	data := body[headerLen-len(rest):]
	data = bytes.TrimSuffix(data, []byte("\r\n"))
	data, ok = bytes.CutSuffix(data, []byte(winrmBoundary+"--"))
	if ok {
		data, ok = bytes.CutSuffix(bytes.TrimRight(data, " \t"), []byte("--"))
	}
	if !ok {
		return msg, errors.New("encrypted WinRM response is missing its closing boundary")
	}
	msg.payload = data
	return msg, nil
}

func (m *encryptedMessage) parseMetadata(first, second []byte, protocol string) error {
	if bytes.HasPrefix(first, []byte("OriginalContent:")) {
		first, second = second, first
	}
	// A Kerberos envelope may also use SPNEGO for the inner label
	// (MS-WSMV 2.2.9.1.2.2.1).
	inner, ok := bytes.CutPrefix(first, []byte("Content-Type:"))
	label := string(bytes.TrimSpace(inner))
	allowed := label == protocol || (protocol == winrmKerberosProtocol && label == winrmProtocol)
	if !ok || !allowed {
		return errors.New("invalid encrypted WinRM metadata protocol")
	}
	value, ok := bytes.CutPrefix(second, []byte("OriginalContent:"))
	if !ok {
		return errors.New("encrypted WinRM response is missing OriginalContent")
	}
	// The examples in MS-WSMV 4.5 include a type= prefix.
	value = bytes.TrimPrefix(bytes.TrimSpace(value), []byte("type="))
	contentType, size, ok := strings.Cut(string(value), ";Length=")
	if !ok || (contentType != transport.ContentTypeSOAP && contentType != soapUTF16) {
		return errors.New("invalid WinRM OriginalContent")
	}
	length, err := strconv.ParseUint(size, 10, 64)
	if err != nil {
		return errors.New("invalid WinRM OriginalContent length")
	}
	if length > transport.MaxEnvelopeSize {
		return transport.ErrResponseTooLarge
	}
	m.contentType = contentType
	m.length = int(length)
	return nil
}

func isWinRMBoundary(line []byte) bool {
	return bytes.HasPrefix(line, []byte("--")) && string(bytes.TrimSpace(line[2:])) == winrmBoundary
}
