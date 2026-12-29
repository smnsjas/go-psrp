package client

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/smnsjas/go-psrp/wsman"
)

func requestTestConfig() Config {
	cfg := DefaultConfig()
	cfg.AuthType, cfg.Username, cfg.Password = AuthBasic, "local", "example"
	return cfg
}

func TestClientWSManRequestOptions(t *testing.T) {
	// Stop after capturing the first SOAP request. The response is deliberately
	// an error so no server-side state or remote PowerShell session is needed.
	request := make(chan string, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		request <- string(body)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer server.Close()
	cfg := requestTestConfig()
	cfg.WSManOptions = wsman.RequestOptions{Locale: "de-DE", DataLocale: "zh-Hant-TW", ReceiveTimeout: 3 * time.Second}
	c, err := New(server.URL, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.transport.CloseIdleConnections()
	c.transport.Client().Transport = server.Client().Transport
	_, err = c.wsman.Receive(t.Context(), &wsman.EndpointReference{ResourceURI: wsman.ResourceURIPowerShell}, "")
	if err == nil {
		t.Fatal("expected the local test server's error")
	}
	select {
	case body := <-request:
		for _, fragment := range []string{`<w:Locale xml:lang="de-DE"`, `<p:DataLocale xml:lang="zh-Hant-TW"`, ">PT3S<"} {
			if !strings.Contains(body, fragment) {
				t.Errorf("missing %q in request", fragment)
			}
		}
	default:
		t.Fatalf("no request reached test server: %v", err)
	}
}

func TestClientRejectsInvalidTimeouts(t *testing.T) {
	for _, edit := range []func(*Config){
		func(cfg *Config) { cfg.PipelineChannelTimeout = -1 },
		func(cfg *Config) { cfg.WSManOptions.ReceiveTimeout = -1 },
		func(cfg *Config) {
			cfg.Transport = TransportHvSocket
			cfg.VMID = "fb49814a-4256-4a7f-9ab0-a0393b719cd5"
			cfg.HvSocketOptions.WriteTimeout = -1
		},
	} {
		cfg := requestTestConfig()
		edit(&cfg)
		if _, err := New("localhost", cfg); err == nil {
			t.Error("invalid timeout accepted")
		}
	}
}
