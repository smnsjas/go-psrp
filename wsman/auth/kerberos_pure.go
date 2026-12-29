package auth

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/go-krb5/krb5/client"
	"github.com/go-krb5/krb5/config"
	"github.com/go-krb5/krb5/credentials"
	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/spnego"

	"github.com/smnsjas/go-psrp/wsman/transport"
)

// ContextKeyIsHTTPS is the context key for detecting HTTPS transport.
const ContextKeyIsHTTPS = contextKey("isHTTPS")

// PureKerberosProvider implements SecurityProvider using the pure Go gokrb5 library.
type PureKerberosProvider struct {
	client *client.Client

	exchange   *spnego.SPNEGO
	layer      *gssapi.SecurityLayerSession
	targetSPN  string
	isComplete bool
	isHTTPS    bool
}

// PureKerberosConfig holds the configuration for the PureKerberosProvider.
type PureKerberosConfig struct {
	Realm        string
	Krb5ConfPath string
	KeytabPath   string
	CCachePath   string
	Credentials  *Credentials
}

// ErrNoKerberosConfig indicates an absent system configuration before login.
// An explicit configuration error or a failed login never returns this error.
var ErrNoKerberosConfig = errors.New("default Kerberos configuration not found")

// NewPureKerberosProvider creates a new pure Go Kerberos provider.
func NewPureKerberosProvider(cfg PureKerberosConfig, targetSPN string) (*PureKerberosProvider, error) {
	const systemConfig = "/etc/krb5.conf"
	defaultConfig := false
	if cfg.Krb5ConfPath == "" {
		cfg.Krb5ConfPath = os.Getenv("KRB5_CONFIG")
		if cfg.Krb5ConfPath == "" {
			defaultConfig = true
			cfg.Krb5ConfPath = systemConfig
		}
	}
	conf, err := config.Load(cfg.Krb5ConfPath)
	if err != nil {
		if defaultConfig && errors.Is(err, os.ErrNotExist) {
			if _, statErr := os.Lstat(systemConfig); errors.Is(statErr, os.ErrNotExist) {
				return nil, fmt.Errorf("%w: %w", ErrNoKerberosConfig, err)
			}
		}
		return nil, fmt.Errorf("load krb5.conf from %s: %w", cfg.Krb5ConfPath, err)
	}

	var cl *client.Client

	// 1. Try Keytab
	if cfg.KeytabPath != "" {
		kt, err := keytab.Load(cfg.KeytabPath)
		if err != nil {
			return nil, fmt.Errorf("load keytab from %s: %w", cfg.KeytabPath, err)
		}
		// Need username from somewhere. Credentials?
		username := ""
		if cfg.Credentials != nil {
			username = cfg.Credentials.Username
		}
		cl = client.NewWithKeytab(username, cfg.Realm, kt, conf, client.DisablePAFXFAST(true))
	} else if cfg.CCachePath != "" {
		// 2. Try CCache
		cc, err := credentials.LoadCCache(strings.TrimPrefix(cfg.CCachePath, "FILE:"))
		if err != nil {
			return nil, fmt.Errorf("load ccache from %s: %w", cfg.CCachePath, err)
		}
		cl, err = client.NewFromCCache(cc, conf, client.DisablePAFXFAST(true))
		if err != nil {
			return nil, fmt.Errorf("create client from ccache: %w", err)
		}
	} else if cfg.Credentials != nil {
		// 3. Password
		cl = client.NewWithPassword(
			cfg.Credentials.Username,
			cfg.Realm,
			cfg.Credentials.Password,
			conf,
			client.DisablePAFXFAST(true),
		)
	} else {
		return nil, fmt.Errorf("no credentials provided (keytab, ccache, or password required)")
	}

	// Login to get TGT
	if err := cl.Login(); err != nil {
		cl.Destroy()
		return nil, fmt.Errorf("kerberos login: %w", err)
	}

	return &PureKerberosProvider{
		client:    cl,
		targetSPN: targetSPN,
	}, nil
}

// Complete returns true if the authentication handshake is complete.
func (p *PureKerberosProvider) Complete() bool {
	return p.isComplete
}

// Step performs an authentication step.
func (p *PureKerberosProvider) Step(ctx context.Context, inputToken []byte) ([]byte, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if p.client == nil {
		return nil, false, fmt.Errorf("kerberos provider is closed")
	}
	if len(inputToken) > 0 {
		return nil, false, p.finish(inputToken)
	}
	if p.exchange != nil {
		return nil, false, fmt.Errorf("kerberos exchange has already started")
	}

	p.isHTTPS, _ = ctx.Value(ContextKeyIsHTTPS).(bool)
	options := []spnego.KRB5TokenOption{spnego.MutualAuthentication()}
	if !p.isHTTPS {
		// WinRM over HTTP uses ordered Kerberos Wrap tokens in both directions.
		options = append(options, spnego.SequenceDetection())
	}
	if binding, ok := ctx.Value(tlsChannelBindingKey).(*gssapi.ChannelBinding); ok {
		options = append(options, spnego.ChannelBinding(binding))
	}
	exchange := spnego.SPNEGOClient(p.client, p.targetSPN, options...)
	token, err := exchange.InitSecContext()
	if err != nil {
		return nil, false, fmt.Errorf("initialize Kerberos exchange: %w", err)
	}
	raw, err := token.Marshal()
	if err != nil {
		return nil, false, fmt.Errorf("encode Kerberos token: %w", err)
	}
	p.exchange = exchange
	return raw, true, nil
}

func (p *PureKerberosProvider) finish(token []byte) error {
	if p.exchange == nil || p.isComplete {
		return fmt.Errorf("no pending Kerberos exchange")
	}
	var reply spnego.NegTokenResp
	if err := reply.Unmarshal(token); err != nil {
		return fmt.Errorf("decode Kerberos negotiation reply: %w", err)
	}
	if reply.State() != spnego.NegStateAcceptCompleted {
		return fmt.Errorf("kerberos negotiation incomplete (state %d)", reply.State())
	}
	mech := reply.SupportedMech
	if len(mech) != 0 && !mech.Equal(gssapi.OIDKRB5.OID()) && !mech.Equal(gssapi.OIDMSLegacyKRB5.OID()) {
		return fmt.Errorf("server selected a mechanism other than Kerberos")
	}
	if err := p.exchange.VerifyMutual(token); err != nil {
		return fmt.Errorf("verify Kerberos mutual authentication: %w", err)
	}
	if !p.isHTTPS {
		layer, err := p.exchange.NewSecurityLayerSession(
			gssapi.SecurityLayerConfidentiality, transport.MaxWireResponseSize, gssapi.DCEStyle(),
		)
		if err != nil {
			return fmt.Errorf("initialize Kerberos message protection: %w", err)
		}
		p.layer = layer
	}
	p.isComplete = true
	return nil
}

// ProcessResponse verifies the acceptor's final Kerberos token.
func (p *PureKerberosProvider) ProcessResponse(ctx context.Context, header string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	scheme, encoded, _ := strings.Cut(header, " ")
	if !strings.EqualFold(scheme, schemeNegotiate) || encoded == "" {
		return fmt.Errorf("missing Kerberos mutual authentication token")
	}
	token, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return fmt.Errorf("decode Kerberos mutual authentication token: %w", err)
	}
	return p.finish(token)
}

func (p *PureKerberosProvider) reset() error {
	p.exchange = nil
	p.layer = nil
	p.isComplete = false
	return nil
}

// Close releases resources.
func (p *PureKerberosProvider) Close() error {
	if p.client != nil {
		p.client.Destroy()
		p.client = nil
	}
	return p.reset()
}

// Wrap seals data and adds the MS-WSMV encryption header length.
func (p *PureKerberosProvider) Wrap(data []byte) ([]byte, error) {
	if p.layer == nil {
		return nil, fmt.Errorf("kerberos message protection is unavailable")
	}
	token, err := p.layer.Wrap(data)
	if err != nil {
		return nil, fmt.Errorf("wrap Kerberos message: %w", err)
	}
	return append(binary.LittleEndian.AppendUint32(nil, kerberosSignatureLength(token)), token...), nil
}

// The encryption header contains the RFC 4121 header, the rotated DCE
// trailer (EC plus RRC), and the AES confounder.
func kerberosSignatureLength(token []byte) uint32 {
	const aesConfounderLen = 16
	return gssapi.HdrLen + aesConfounderLen +
		uint32(binary.BigEndian.Uint16(token[4:6])) + uint32(binary.BigEndian.Uint16(token[6:8]))
}

// Unwrap verifies the protected MS-WSMV message and returns its SOAP payload.
func (p *PureKerberosProvider) Unwrap(data []byte) ([]byte, error) {
	if p.layer == nil {
		return nil, fmt.Errorf("kerberos message protection is unavailable")
	}
	if len(data) < 4+gssapi.HdrLen {
		return nil, fmt.Errorf("incomplete Kerberos message header")
	}
	length := binary.LittleEndian.Uint32(data[:4])
	if int64(length) > int64(len(data)-4) || length != kerberosSignatureLength(data[4:]) {
		return nil, fmt.Errorf("invalid Kerberos message header length")
	}
	return p.layer.Unwrap(data[4:])
}
