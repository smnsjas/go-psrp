package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/go-krb5/krb5/client"
	"github.com/go-krb5/krb5/config"
	"github.com/go-krb5/krb5/credentials"
	"github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/service"
	"github.com/go-krb5/krb5/spnego"
	"github.com/go-krb5/krb5/types"
)

const (
	testKerberosAES = etypeID.AES256_CTS_HMAC_SHA1_96
	// MS-WSMV counts the 16-byte token header, 44 rotated bytes and 16-byte confounder.
	testKerberosHeaderLen = 76
)

// Cache both tickets so CI exercises the real SPNEGO exchange without a KDC
// or any dependence on the user's Kerberos installation.
func newKerberosTestPair(t *testing.T) (*PureKerberosProvider, *spnego.SPNEGO) {
	t.Helper()
	const realm = "EXAMPLE.TEST"
	const target = "WSMAN/host.example.test"
	now := time.Now().UTC()
	expires := now.Add(time.Hour)
	user := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "fixture")
	kt := keytab.New()
	cache := credentials.NewV4CCache()
	cache.SetDefaultPrincipal(credentials.NewPrincipal(user, realm))
	for _, spn := range []string{"krbtgt/" + realm, target} {
		if err := kt.AddEntry(spn, realm, rand.Text(), now, 1, testKerberosAES); err != nil {
			t.Fatal(err)
		}
		server := types.NewPrincipalName(nametype.KRB_NT_SRV_INST, spn)
		ticket, key, err := messages.NewTicket(user, realm, server, realm, types.NewKrbFlags(),
			kt, testKerberosAES, 1, now, now, expires, expires)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := ticket.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		cache.AddCredential(&credentials.Credential{
			Client: credentials.NewPrincipal(user, realm), Server: credentials.NewPrincipal(server, realm),
			AuthTime: now, StartTime: now, EndTime: expires, RenewTill: expires,
			TicketFlags: types.NewKrbFlags(), Ticket: raw, Key: key,
		})
	}
	conf := config.New()
	conf.LibDefaults.DNSLookupKDC = false
	cl, err := client.NewFromCCache(cache, conf)
	if err != nil {
		t.Fatal(err)
	}
	provider := &PureKerberosProvider{client: cl, targetSPN: target}
	t.Cleanup(func() { _ = provider.Close() })
	return provider, spnego.SPNEGOService(kt, service.AssertAcceptorSubkey(true))
}

func TestWinRMProtectionRequest(t *testing.T) {
	const common = gssapi.ContextFlagMutual | gssapi.ContextFlagInteg | gssapi.ContextFlagConf
	for _, tc := range []struct {
		scheme string
		want   uint32
	}{
		{schemeHTTP, common | gssapi.ContextFlagReplay | gssapi.ContextFlagSequence},
		{schemeHTTPS, common},
	} {
		t.Run(tc.scheme, func(t *testing.T) {
			provider, _ := newKerberosTestPair(t)
			ctx := context.WithValue(t.Context(), ContextKeyIsHTTPS, tc.scheme == schemeHTTPS)
			request, _, err := provider.Step(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}

			// Inspect the flags sent to WinRM using the fixture's cached service ticket.
			var token spnego.SPNEGOToken
			if err := token.Unmarshal(request); err != nil {
				t.Fatal(err)
			}
			var mech spnego.KRB5Token
			if err := mech.Unmarshal(token.NegTokenInit.MechTokenBytes); err != nil {
				t.Fatal(err)
			}
			_, key, err := provider.client.GetServiceTicket(provider.targetSPN)
			if err != nil {
				t.Fatal(err)
			}
			if err := mech.APReq.DecryptAuthenticator(key); err != nil {
				t.Fatal(err)
			}
			var checksum gssapi.AuthenticatorChecksum
			if err := checksum.Unmarshal(mech.APReq.Authenticator.Cksum.Checksum); err != nil {
				t.Fatal(err)
			}
			if checksum.Flags != tc.want {
				t.Errorf("authenticator flags = %#x, want %#x", checksum.Flags, tc.want)
			}
		})
	}
}

func TestPureKerberosWinRMExchange(t *testing.T) {
	provider, acceptor := newKerberosTestPair(t)
	request, more, err := provider.Step(t.Context(), nil)
	if err != nil || !more || provider.Complete() {
		t.Fatalf("initial exchange: more=%t complete=%t err=%v", more, provider.Complete(), err)
	}
	var token spnego.SPNEGOToken
	if err := token.Unmarshal(request); err != nil {
		t.Fatal(err)
	}
	if ok, _, status := acceptor.AcceptSecContext(&token); !ok {
		t.Fatal(status.Message)
	}
	reply, err := token.ResponseToken()
	if err != nil {
		t.Fatal(err)
	}
	header := testNegotiateScheme + " " + base64.StdEncoding.EncodeToString(reply)
	if err := provider.ProcessResponse(t.Context(), header); err != nil || !provider.Complete() {
		t.Fatalf("mutual authentication: complete=%t err=%v", provider.Complete(), err)
	}

	// Check the wire fields directly. A same-library round trip can hide
	// a change that counts the DCE filler in the advertised rotation.
	sealed, err := provider.Wrap([]byte(testSOAPRequest))
	if err != nil {
		t.Fatal(err)
	}
	if len(sealed) != 4+testKerberosHeaderLen+len(testSOAPRequest) ||
		binary.LittleEndian.Uint32(sealed) != testKerberosHeaderLen {
		t.Fatal("incorrect WinRM encryption header length")
	}
	wrap := sealed[4:]
	if wrap[2] != gssapi.FlagSealed|gssapi.FlagAcceptorSubkey {
		t.Fatalf("unexpected wrap flags %#x", wrap[2])
	}
	ec, rrc := binary.BigEndian.Uint16(wrap[4:]), binary.BigEndian.Uint16(wrap[6:])
	if ec != 16 || rrc != 28 {
		t.Fatalf("AES-256 DCE layout: got EC=%d RRC=%d, want EC=16 RRC=28", ec, rrc)
	}
}

func TestPureKerberosWinRMResponse(t *testing.T) {
	key := types.EncryptionKey{KeyType: testKerberosAES, KeyValue: make([]byte, 32)}
	rand.Read(key.KeyValue)
	session := func(initiator bool) *gssapi.SecurityLayerSession {
		t.Helper()
		layer, err := gssapi.NewSecurityLayerSession(key, gssapi.SecurityLayerConfidentiality,
			initiator, 0, gssapi.DCEStyle(), gssapi.AcceptorSubkey())
		if err != nil {
			t.Fatal(err)
		}
		return layer
	}
	receiver := PureKerberosProvider{layer: session(true)}
	rt := negotiateRoundTripper{provider: &receiver}
	sender := session(false)
	for _, body := range [][]byte{[]byte("<first/>"), []byte("<second/>")} {
		token, err := sender.Wrap(body)
		if err != nil {
			t.Fatal(err)
		}
		message := append(binary.LittleEndian.AppendUint32(nil, testKerberosHeaderLen), token...)
		wire, ct := wrapWinRMMultipart(message, len(body), winrmProtocol)
		resp := &http.Response{
			Header: http.Header{testContentTypeHeader: {ct}},
			Body:   io.NopCloser(bytes.NewReader(wire)),
		}
		if err := rt.decryptResponse(resp, winrmProtocol); err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || !bytes.Equal(got, body) {
			t.Fatalf("unwrapped %q, want %q, err=%v", got, body, err)
		}
		if _, err := receiver.Unwrap(message); err == nil {
			t.Fatal("accepted the same message twice")
		}
	}
}
