package hvsock

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/google/uuid"
)

var (
	// PsrpBrokerServiceID identifies the broker connection (vmicvmsession).
	PsrpBrokerServiceID = uuid.MustParse("999e53d4-3d5c-4c3e-8779-bed06ec056e1")
	// PsrpServerServiceID identifies the connection to the PowerShell process.
	PsrpServerServiceID = uuid.MustParse("a5201c21-2770-4c11-a68e-f182edb29220")
)

const (
	versionRequest = "VERSION"
	clientVersion  = "VERSION_2"
	versionPrefix  = "VERSION_"
	ackPass        = "PASS"
	ackFail        = "FAIL"
	requestConfig  = "CONF"
	tokenPrefix    = "TOKEN "

	defaultAuthTimeout  = 10 * time.Second
	maxTokenResponseLen = 16 * 1024
	variableReplyIdle   = 50 * time.Millisecond
)

// Verbose enables metadata-only broker diagnostics.
var Verbose = os.Getenv("PSRP_DEBUG") != ""

func debugf(format string, args ...any) {
	if Verbose {
		log.Printf("[hvsock] "+format, args...)
	}
}

type authExchange struct {
	conn     net.Conn
	deadline time.Time
}

func runAuthExchange(ctx context.Context, conn net.Conn, exchange func(authExchange) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline := time.Now().Add(defaultAuthTimeout)
	if callerDeadline, ok := ctx.Deadline(); ok && callerDeadline.Before(deadline) {
		deadline = callerDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return fmt.Errorf("set authentication deadline: %w", err)
	}
	// Each socket belongs to this stage until the handshake succeeds.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	err := exchange(authExchange{conn: conn, deadline: deadline})
	stop()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	err = conn.SetDeadline(time.Time{})
	if errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) {
		// The broker may close immediately after consuming our last acknowledgment.
		return nil
	}
	return err
}

func authenticateBrokerContext(ctx context.Context, conn net.Conn, domain, user, pass, configName string) (string, error) {
	var token string
	err := runAuthExchange(ctx, conn, func(exchange authExchange) error {
		var err error
		token, err = exchange.broker(domain, user, pass, configName)
		return err
	})
	return token, err
}

func authenticateTokenContext(ctx context.Context, conn net.Conn, token string) error {
	return runAuthExchange(ctx, conn, func(exchange authExchange) error {
		if err := exchange.negotiate(); err != nil {
			return err
		}
		return exchange.submit("token", []byte(tokenPrefix+token))
	})
}

// Authenticate performs the broker stage on a caller-supplied connection.
// Use ConnectAndAuthenticate to connect through both stages to PowerShell.
func Authenticate(conn net.Conn, domain, user, pass, configName string) error {
	_, err := authenticateBrokerContext(context.Background(), conn, domain, user, pass, configName)
	return err
}

func (a authExchange) broker(domain, user, pass, configName string) (string, error) {
	if err := a.negotiate(); err != nil {
		return "", err
	}
	if domain == "" || domain == "." {
		domain = "localhost"
	}
	if err := a.submit("domain", encodeUTF16LE(domain)); err != nil {
		return "", err
	}
	if err := a.submit("username", encodeUTF16LE(user)); err != nil {
		return "", err
	}
	if err := a.sendOptional("password", "EMPTYPW", "NONEMPTYPW", pass); err != nil {
		return "", err
	}

	status, err := a.readStatus()
	if err != nil {
		return "", fmt.Errorf("read credential status: %w", err)
	}
	switch status {
	case ackFail:
		return "", errors.Join(errors.New("authentication failed: invalid credentials"), a.write("credential status", []byte(ackFail)))
	case ackPass:
		// A legacy peer does not issue a token. The two-stage dialer rejects it.
		return "", a.write("credential status", []byte(ackPass))
	case requestConfig:
		if err := a.sendOptional("configuration", "EMPTYCF", "NONEMPTYCF", configName); err != nil {
			return "", err
		}
	default:
		return "", errors.New("unexpected credential status")
	}

	return a.receiveBrokerToken()
}

func (a authExchange) receiveBrokerToken() (string, error) {
	reply, err := a.readVariable(maxTokenResponseLen)
	if err != nil {
		return "", fmt.Errorf("read broker token: %w", err)
	}
	token, ok := strings.CutPrefix(reply, tokenPrefix)
	token = strings.TrimSpace(token)
	if !ok || token == "" {
		return "", errors.New("broker returned an invalid token response")
	}
	debugf("Broker token received; bytes=%d", len(token))
	if err := a.write("token acknowledgment", []byte(ackPass)); err != nil {
		return "", err
	}
	return token, nil
}

func (a authExchange) negotiate() error {
	if err := a.write("version request", []byte(versionRequest)); err != nil {
		return err
	}
	version, err := a.readVariable(16)
	if err != nil {
		return fmt.Errorf("read version response: %w", err)
	}
	suffix, ok := strings.CutPrefix(version, versionPrefix)
	if !ok || suffix == "" || strings.IndexFunc(suffix, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
		return errors.New("peer did not return a supported PowerShell Direct version")
	}
	return a.submit("version", []byte(clientVersion))
}

func (a authExchange) sendOptional(field, empty, nonempty, value string) error {
	if value == "" {
		return a.write(field, []byte(empty))
	}
	if err := a.submit(field+" prompt", []byte(nonempty)); err != nil {
		return err
	}
	data := encodeUTF16LE(value)
	defer clear(data)
	return a.write(field, data)
}

func (a authExchange) submit(field string, data []byte) error {
	if err := a.write(field, data); err != nil {
		return err
	}
	status, err := a.readStatus()
	if err != nil {
		return fmt.Errorf("read %s acknowledgment: %w", field, err)
	}
	if status != ackPass {
		return fmt.Errorf("peer rejected %s", field)
	}
	return nil
}

func (a authExchange) write(field string, data []byte) error {
	n, err := a.conn.Write(data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	if err != nil {
		return fmt.Errorf("send %s: %w", field, err)
	}
	debugf("Sent %s; bytes=%d", field, n)
	return nil
}

func (a authExchange) readStatus() (string, error) {
	var status [4]byte
	if _, err := io.ReadFull(a.conn, status[:]); err != nil {
		return "", err
	}
	return string(status[:]), nil
}

// PowerShell Direct sends version and token replies with no length field.
// Null-terminated replies can finish immediately. For older unterminated
// replies, bounded read inactivity marks the end of the response. This cannot
// distinguish a complete token from one that stalls longer than the interval.
func (a authExchange) readVariable(maxBytes int) (value string, err error) {
	defer func() {
		if restore := a.conn.SetReadDeadline(a.deadline); restore != nil && !errors.Is(restore, io.ErrClosedPipe) && !errors.Is(restore, net.ErrClosed) {
			err = errors.Join(err, restore)
		}
	}()
	buffer := make([]byte, maxBytes+1)
	var used int
	for used < len(buffer) {
		n, err := a.conn.Read(buffer[used:])
		if n > 0 {
			used += n
			if end := bytes.IndexByte(buffer[:used], 0); end >= 0 && end <= maxBytes {
				return string(buffer[:end]), nil
			}
		}
		if err != nil {
			var timeout net.Error
			if used > 0 && used <= maxBytes && errors.As(err, &timeout) && timeout.Timeout() {
				return string(buffer[:used]), nil
			}
			return "", err
		}
		if n == 0 {
			return "", io.ErrNoProgress
		}
		if err := a.conn.SetReadDeadline(minTime(a.deadline, time.Now().Add(variableReplyIdle))); err != nil {
			return "", err
		}
	}
	return "", fmt.Errorf("broker response exceeds %d bytes", maxBytes)
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func encodeUTF16LE(s string) []byte {
	runes := utf16.Encode([]rune(s))
	defer clear(runes)
	buf := make([]byte, len(runes)*2)
	for i, r := range runes {
		binary.LittleEndian.PutUint16(buf[i*2:], r)
	}
	return buf
}
