//go:build windows
// +build windows

package auth

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
	"syscall"
	"unsafe"

	"github.com/alexbrainman/sspi"
	"golang.org/x/sys/windows"
)

const sspiRequiredFlags = sspi.ISC_REQ_CONNECTION |
	sspi.ISC_REQ_MUTUAL_AUTH |
	sspi.ISC_REQ_INTEGRITY |
	sspi.ISC_REQ_CONFIDENTIALITY |
	sspi.ISC_REQ_REPLAY_DETECT |
	sspi.ISC_REQ_SEQUENCE_DETECT

// SSPIConfig holds configuration for the SSPI provider.
type SSPIConfig struct {
	UseDefaultCreds bool
	// Negotiate opts into Microsoft Negotiate over verified HTTPS.
	Negotiate bool
	Username  string
	Password  string
	Domain    string
}

// SSPIProvider implements the SecurityProvider interface using Windows SSPI.
// It uses Kerberos by default and supports TLS channel binding.
type SSPIProvider struct {
	username        string
	password        string
	domain          string
	targetSPN       string
	packageName     string
	complete        bool
	channelBindings []byte // Store CBT for reuse in Update calls

	// Internal state
	cred       *sspi.Credentials
	ctx        *sspi.Context
	targetName *uint16
	maxToken   uint32
}

// NewSSPIProvider creates a new SSPI-based provider.
func NewSSPIProvider(config SSPIConfig, targetSPN string) (*SSPIProvider, error) {
	packageName := sspi.MICROSOFT_KERBEROS_NAME
	if config.Negotiate {
		packageName = sspi.NEGOSSP_NAME
	}
	pkgInfo, err := sspi.QueryPackageInfo(packageName)
	if err != nil {
		return nil, fmt.Errorf("query SSPI %s package: %w", packageName, err)
	}

	return &SSPIProvider{
		username:    config.Username,
		password:    config.Password,
		domain:      config.Domain,
		targetSPN:   targetSPN,
		packageName: packageName,
		maxToken:    pkgInfo.MaxToken,
	}, nil
}

func (p *SSPIProvider) authScheme() string { return p.packageName }

func (p *SSPIProvider) requiresVerifiedTLS() bool { return p.packageName == sspi.NEGOSSP_NAME }

// Complete returns true if the authentication exchange is complete.
func (p *SSPIProvider) Complete() bool {
	return p.complete
}

func (p *SSPIProvider) Wrap(data []byte) ([]byte, error) {
	if p.ctx == nil {
		return nil, fmt.Errorf("cannot wrap: context not initialized")
	}
	if !p.complete {
		return nil, fmt.Errorf("cannot wrap: authentication not complete")
	}

	_, maxSignature, blockSize, securityTrailer, err := p.ctx.Sizes()
	if err != nil {
		return nil, fmt.Errorf("query context sizes: %w", err)
	}
	if maxSignature == 0 {
		return nil, fmt.Errorf("integrity services unavailable")
	}

	var buffers [3]sspi.SecBuffer
	buffers[0].Set(sspi.SECBUFFER_TOKEN, make([]byte, securityTrailer))
	buffers[1].Set(sspi.SECBUFFER_DATA, data)
	buffers[2].Set(sspi.SECBUFFER_PADDING, make([]byte, blockSize))

	ret := sspi.EncryptMessage(p.ctx.Handle, 0, sspi.NewSecBufferDesc(buffers[:]), 0)
	if ret != sspi.SEC_E_OK {
		return nil, sspiCallError("EncryptMessage", ret)
	}

	return marshalSSPIMessage(buffers[0].Bytes(), buffers[1].Bytes(), buffers[2].Bytes())
}

// MS-WSMV 2.2.9.1.1.2.2 prefixes the protected message with the token size alone.
func marshalSSPIMessage(token, ciphertext, padding []byte) ([]byte, error) {
	signatureLen := len(token)
	if uint64(signatureLen) > uint64(^uint32(0)) {
		return nil, fmt.Errorf("signature length overflow: %d", signatureLen)
	}

	totalLen := 4 + signatureLen + len(ciphertext) + len(padding)
	output := make([]byte, 0, totalLen)
	output = binary.LittleEndian.AppendUint32(output, uint32(signatureLen))
	output = append(output, token...)
	output = append(output, ciphertext...)
	output = append(output, padding...)

	return output, nil
}

func (p *SSPIProvider) Unwrap(data []byte) ([]byte, error) {
	if p.ctx == nil {
		return nil, fmt.Errorf("cannot unwrap: context not initialized")
	}
	if !p.complete {
		return nil, fmt.Errorf("cannot unwrap: authentication not complete")
	}
	if len(data) < 4 {
		return nil, fmt.Errorf("data too short for MS-WSMV format: %d bytes", len(data))
	}

	signatureLen := binary.LittleEndian.Uint32(data[0:4])
	const maxSignatureLen = 100 * 1024 * 1024
	if signatureLen > maxSignatureLen {
		return nil, fmt.Errorf("signature length too large: %d > %d", signatureLen, maxSignatureLen)
	}
	if len(data) < 4+int(signatureLen) {
		return nil, fmt.Errorf("data too short for signature: need %d, have %d", 4+int(signatureLen), len(data))
	}

	stream := data[4:]

	var buffers [2]sspi.SecBuffer
	buffers[0].Set(sspi.SECBUFFER_STREAM, stream)
	buffers[1].Set(sspi.SECBUFFER_DATA, []byte{})

	var qop uint32
	ret := sspi.DecryptMessage(p.ctx.Handle, sspi.NewSecBufferDesc(buffers[:]), 0, &qop)
	if ret != sspi.SEC_E_OK {
		return nil, sspiCallError("DecryptMessage", ret)
	}

	if qop != 0 {
		return nil, fmt.Errorf("unexpected SSPI message protection QOP 0x%x", qop)
	}
	return buffers[1].Bytes(), nil
}

// ProcessResponse processes the final mutual authentication token (AP-REP) from the server.
func (p *SSPIProvider) ProcessResponse(ctx context.Context, authHeader string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.ctx == nil || p.complete {
		return errors.New("no pending SSPI exchange")
	}
	scheme, encoded, _ := strings.Cut(authHeader, " ")
	if !strings.EqualFold(scheme, p.authScheme()) || encoded == "" {
		return errors.New("missing SSPI mutual authentication token")
	}
	serverToken, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return fmt.Errorf("decode SSPI token: %w", err)
	}
	out, complete, err := p.updateContextWithChannelBindings(serverToken)
	if err != nil {
		return fmt.Errorf("process SSPI mutual authentication token: %w", err)
	}
	if !complete || len(out) != 0 {
		return errors.New("SSPI exchange requires another leg")
	}
	p.complete = true
	return nil
}

// Step performs a step in the SSPI handshake.
func (p *SSPIProvider) Step(ctx context.Context, serverToken []byte) ([]byte, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	verified, _ := ctx.Value(verifiedTLSContextKey).(bool)
	cbtHash, _ := ctx.Value(ContextKeyChannelBindings).([]byte)
	if p.requiresVerifiedTLS() && (!verified || len(cbtHash) == 0) {
		return nil, false, errors.New("SSPI Negotiate requires HTTPS with verified TLS channel binding")
	}
	if p.complete {
		return nil, false, errors.New("SSPI exchange is already complete")
	}
	if p.cred == nil {
		tname, err := syscall.UTF16PtrFromString(p.targetSPN)
		if err != nil {
			return nil, false, fmt.Errorf("convert SPN to UTF-16: %w", err)
		}
		p.targetName = tname
		if len(cbtHash) > 0 {
			bindings, bindErr := makeChannelBindings(cbtHash)
			if bindErr != nil {
				return nil, false, bindErr
			}
			p.channelBindings = bindings
		}
		if err := p.initializeCredentials(); err != nil {
			return nil, false, err
		}
	}
	out, complete, err := p.updateContextWithChannelBindings(serverToken)
	p.complete = complete
	return out, !complete, err
}

// initializeCredentials acquires SSPI credentials and creates the client context.
func (p *SSPIProvider) initializeCredentials() error {
	var err error

	if p.username == "" {
		// Use current user (SSO)
		p.cred, err = sspi.AcquireCredentials("", p.packageName, sspi.SECPKG_CRED_OUTBOUND, nil)
	} else {
		// Build auth identity for explicit credentials
		identity, password, identityErr := buildAuthIdentity(p.domain, p.username, p.password)
		if identityErr != nil {
			return fmt.Errorf("build auth identity: %w", identityErr)
		}
		defer clear(password)
		// #nosec G103 -- AcquireCredentials takes the Win32 identity through a byte pointer.
		p.cred, err = sspi.AcquireCredentials("", p.packageName, sspi.SECPKG_CRED_OUTBOUND, (*byte)(unsafe.Pointer(&identity)))
	}
	if err != nil {
		return fmt.Errorf("acquire SSPI credentials: %w", err)
	}

	p.ctx = sspi.NewClientContext(p.cred, sspiRequiredFlags)
	return nil
}

func sspiCallError(op string, status syscall.Errno) error {
	return fmt.Errorf("SSPI %s returned 0x%x: %w", op, uint64(status), status)
}

func (p *SSPIProvider) updateContextWithChannelBindings(serverToken []byte) ([]byte, bool, error) {
	// Prepare input buffers.
	// On the first call, SSPI expects no input token. Passing an empty
	// TOKEN buffer can return SEC_E_INVALID_TOKEN on some systems.
	var inBuf [2]sspi.SecBuffer
	var inBufs *sspi.SecBufferDesc

	if len(serverToken) > 0 {
		// TOKEN buffer first
		inBuf[0].Set(sspi.SECBUFFER_TOKEN, serverToken)
		inBufs = &sspi.SecBufferDesc{
			Version:      sspi.SECBUFFER_VERSION,
			BuffersCount: 1,
			Buffers:      &inBuf[0],
		}

		// Add channel bindings if available
		if len(p.channelBindings) > 0 {
			inBuf[1].Set(sspi.SECBUFFER_CHANNEL_BINDINGS, p.channelBindings)
			inBufs.BuffersCount = 2
		}
	} else if len(p.channelBindings) > 0 {
		// First call with CBT only (no input token)
		inBuf[0].Set(sspi.SECBUFFER_CHANNEL_BINDINGS, p.channelBindings)
		inBufs = &sspi.SecBufferDesc{
			Version:      sspi.SECBUFFER_VERSION,
			BuffersCount: 1,
			Buffers:      &inBuf[0],
		}
	}

	// Prepare output buffer
	dst := make([]byte, p.maxToken)
	var outBuf [1]sspi.SecBuffer
	outBuf[0].Set(sspi.SECBUFFER_TOKEN, dst)
	outBufs := &sspi.SecBufferDesc{
		Version:      sspi.SECBUFFER_VERSION,
		BuffersCount: 1,
		Buffers:      &outBuf[0],
	}

	// Call Update
	ret := p.ctx.Update(p.targetName, outBufs, inBufs)
	n := int(outBuf[0].BufferSize)

	if n < 0 || n > len(dst) {
		return nil, false, errors.New("invalid SSPI output token length")
	}

	switch ret {
	case sspi.SEC_E_OK:
		return p.completedToken(dst[:n])
	case sspi.SEC_I_CONTINUE_NEEDED:
		return dst[:n], false, nil
	case sspi.SEC_I_COMPLETE_NEEDED, sspi.SEC_I_COMPLETE_AND_CONTINUE:
		completeRet := sspi.CompleteAuthToken(p.ctx.Handle, outBufs)
		if completeRet != sspi.SEC_E_OK {
			return nil, false, sspiCallError("CompleteAuthToken", completeRet)
		}
		if ret == sspi.SEC_I_COMPLETE_AND_CONTINUE {
			return dst[:n], false, nil
		}
		return p.completedToken(dst[:n])
	default:
		return nil, false, sspiCallError("InitializeSecurityContext", ret)
	}
}

func (p *SSPIProvider) completedToken(token []byte) ([]byte, bool, error) {
	if err := p.ctx.VerifyFlags(); err != nil {
		return nil, false, fmt.Errorf("verify SSPI %s context: %w", p.packageName, err)
	}
	if p.ctx.EstablishedFlags&sspi.ISC_REQ_DELEGATE != 0 {
		return nil, false, errors.New("SSPI context granted unsolicited delegation")
	}
	if p.requiresVerifiedTLS() {
		if err := verifyNegotiatedKerberos(p.ctx); err != nil {
			return nil, false, err
		}
	}
	return token, true, nil
}

func verifyNegotiatedKerberos(ctx *sspi.Context) (err error) {
	// SecPkgContext_NegotiationInfoW reports the chosen security package.
	const secpkgAttrNegotiationInfo = 12
	const secpkgNegotiationComplete = 0
	const secpkgNegotiationDirect = 3
	var info struct {
		Package *sspi.SecPkgInfo
		State   uint32
	}
	// #nosec G103 -- QueryContextAttributes writes a SecPkgContext_NegotiationInfoW through a byte pointer.
	status := sspi.QueryContextAttributes(ctx.Handle, secpkgAttrNegotiationInfo, (*byte)(unsafe.Pointer(&info)))
	if status != sspi.SEC_E_OK {
		return fmt.Errorf("query SSPI negotiation info: %w", status)
	}
	if info.Package == nil {
		return errors.New("SSPI did not report a negotiated authentication package")
	}
	defer func() {
		// #nosec G103 -- SSPI owns the package info and requires freeing it through the original pointer.
		freeStatus := sspi.FreeContextBuffer((*byte)(unsafe.Pointer(info.Package)))
		if freeStatus != sspi.SEC_E_OK {
			err = errors.Join(err, sspiCallError("FreeContextBuffer", freeStatus))
		}
	}()
	if (info.State != secpkgNegotiationComplete && info.State != secpkgNegotiationDirect) ||
		!strings.EqualFold(windows.UTF16PtrToString(info.Package.Name), sspi.MICROSOFT_KERBEROS_NAME) {
		return errors.New("the Negotiate provider requires an established Kerberos authentication context")
	}
	return nil
}

// Close releases the SSPI resources.
func (p *SSPIProvider) Close() error {
	p.password = ""
	return p.reset()
}

func (p *SSPIProvider) reset() error {
	var errs []error
	if p.ctx != nil {
		if p.ctx.Handle != nil {
			if err := p.ctx.Release(); err != nil {
				errs = append(errs, fmt.Errorf("release SSPI context: %w", err))
			}
		}
		p.ctx = nil
	}
	if p.cred != nil {
		if err := p.cred.Release(); err != nil {
			errs = append(errs, fmt.Errorf("release SSPI credentials: %w", err))
		}
		p.cred = nil
	}
	p.targetName = nil
	p.channelBindings = nil
	p.complete = false
	return errors.Join(errs...)
}

// buildAuthIdentity returns the Win32 structure and the temporary password
// encoding, which the caller clears after AcquireCredentials returns.
func buildAuthIdentity(domain, username, password string) (sspi.SEC_WINNT_AUTH_IDENTITY, []uint16, error) {
	var identity sspi.SEC_WINNT_AUTH_IDENTITY
	d, domainLen, err := encodeAuthField(domain)
	if err != nil {
		return identity, nil, fmt.Errorf("encode domain to UTF-16: %w", err)
	}
	u, userLen, err := encodeAuthField(username)
	if err != nil {
		return identity, nil, fmt.Errorf("encode username to UTF-16: %w", err)
	}
	pw, passwordLen, err := encodeAuthField(password)
	if err != nil {
		return identity, nil, fmt.Errorf("encode password to UTF-16: %w", err)
	}
	identity = sspi.SEC_WINNT_AUTH_IDENTITY{
		User:           &u[0],
		UserLength:     userLen,
		Domain:         &d[0],
		DomainLength:   domainLen,
		Password:       &pw[0],
		PasswordLength: passwordLen,
		Flags:          sspi.SEC_WINNT_AUTH_IDENTITY_UNICODE,
	}
	return identity, pw, nil
}

func encodeAuthField(value string) ([]uint16, uint32, error) {
	encoded, err := syscall.UTF16FromString(value)
	if err != nil {
		return nil, 0, err
	}
	size := len(encoded) - 1 // SSPI excludes the terminating NUL.
	if size < 0 || uint64(size) > math.MaxUint32 {
		clear(encoded)
		return nil, 0, errors.New("SSPI identity field exceeds the UTF-16 length limit")
	}
	return encoded, uint32(size), nil
}
