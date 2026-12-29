package powershell

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
)

// The guest can omit newlines between consecutive OutOfProc packets. Present
// complete XML packets to the shared transport with one newline after each.
type hvPacketReadWriter struct {
	r          io.Reader
	w          io.Writer
	buf        []byte
	carry      []byte
	pendingErr error
	scratch    [32 << 10]byte
}

const maxHvPacketBytes = 1 << 20

var hvTrace = os.Getenv("PSRP_HV_TRACE") != ""

func (n *hvPacketReadWriter) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(n.buf) == 0 {
		if n.pendingErr != nil {
			return 0, n.pendingErr
		}
		readN, err := n.r.Read(n.scratch[:])
		if err != nil {
			n.pendingErr = err
		}
		if readN == 0 && err == nil {
			n.pendingErr = io.ErrNoProgress
		}
		n.carry = append(n.carry, n.scratch[:readN]...)
		if bytes.Contains(n.carry, []byte("__HyperVSocketError__")) {
			n.carry = nil
			return 0, errors.New("HvSocket remote transport error")
		}
		n.buf, n.carry, err = splitHvPackets(n.carry)
		if err != nil {
			return 0, err
		}
		if n.pendingErr != nil && len(bytes.TrimSpace(n.carry)) > 0 {
			n.pendingErr = fmt.Errorf("incomplete HvSocket packet: %w", errors.Join(io.ErrUnexpectedEOF, n.pendingErr))
		}
	}
	nn := copy(p, n.buf)
	n.buf = n.buf[nn:]
	return nn, nil
}

func (n *hvPacketReadWriter) Write(p []byte) (int, error) {
	nn, err := n.w.Write(p)
	if nn > 0 && nn < len(p) {
		// A partial frame has no recovery boundary on this stream.
		if socket, ok := n.w.(io.Closer); ok {
			_ = socket.Close()
		}
	}
	if err == nil && nn != len(p) {
		err = io.ErrShortWrite
	}
	return nn, err
}

func splitHvPackets(data []byte) (out, remaining []byte, err error) {
	for len(data) != 0 {
		start := bytes.IndexByte(data, '<')
		if start < 0 {
			break
		}
		data = data[start:]
		isData := bytes.HasPrefix(data, []byte("<Data ")) || bytes.HasPrefix(data, []byte("<Data>"))
		endMarker := []byte("/>")
		limit := 256
		if isData {
			endMarker = []byte("</Data>")
			limit = maxHvPacketBytes
		}
		end := bytes.Index(data[:min(len(data), limit)], endMarker)
		if end < 0 {
			if len(data) >= limit {
				return nil, nil, fmt.Errorf("HvSocket packet exceeds %d bytes or has no closing element", limit)
			}
			break
		}
		end += len(endMarker)
		if !isData && bytes.IndexByte(data[1:end], '<') >= 0 {
			return nil, nil, errors.New("malformed HvSocket control packet")
		}
		if hvTrace {
			// The packet may contain arbitrary remote script or object data.
			log.Printf("[hvsock-backend] packet data=%t bytes=%d", isData, end)
		}
		out = append(out, data[:end]...)
		out = append(out, '\n')
		data = data[end:]
	}
	data = bytes.TrimSpace(data)
	if len(data) >= maxHvPacketBytes {
		return nil, nil, fmt.Errorf("partial HvSocket packet exceeds %d bytes", maxHvPacketBytes)
	}
	return out, data, nil
}
