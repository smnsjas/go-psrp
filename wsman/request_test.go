package wsman

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/smnsjas/go-psrp/wsman/transport"
)

const pullTimeout = "PT20S"

func TestRequestHeaderDefaults(t *testing.T) {
	c := NewClient("", nil)
	const (
		shellLocale = "en-US"
		standard    = "PT60S"
	)
	for _, tc := range []struct {
		action, timeout, locale string
	}{
		{ActionCreate, standard, shellLocale},
		{ActionCommand, standard, shellLocale},
		{ActionSend, standard, shellLocale},
		{ActionConnect, standard, shellLocale},
		{ActionReceive, "PT1S", shellLocale},
		{ActionSignal, standard, shellLocale},
		{ActionPull, pullTimeout, ""},
		{ActionSubscribe, standard, ""},
		{ActionUnsubscribe, standard, ""},
		{ActionEnumerate, standard, ""},
		{ActionDelete, standard, ""},
		{ActionDisconnect, standard, ""},
		{ActionReconnect, standard, ""},
	} {
		t.Run(tc.action, func(t *testing.T) {
			h := c.newRequest(tc.action).Header
			if h.MaxEnvelopeSize == nil || h.MaxEnvelopeSize.Value != 512000 || h.MaxEnvelopeSize.MustUnderstand != "true" {
				t.Fatalf("MaxEnvelopeSize = %+v", h.MaxEnvelopeSize)
			}
			if h.Action.Value != tc.action || h.OperationTimeout != tc.timeout {
				t.Fatalf("action %s, operation timeout %s", h.Action.Value, h.OperationTimeout)
			}
			if tc.locale == "" {
				if h.Locale != nil || h.DataLocale != nil {
					t.Fatal("unexpected locale headers")
				}
			} else if h.Locale == nil || h.DataLocale == nil || h.Locale.Lang != tc.locale || h.DataLocale.Lang != tc.locale {
				t.Fatalf("locale %v, data locale %v", h.Locale, h.DataLocale)
			}
		})
	}
}

func TestRequestOverrides(t *testing.T) {
	const operationTimeout = "PT150S"
	opts := RequestOptions{Locale: "fr-CA", OperationTimeout: 150 * time.Second, ReceiveTimeout: 1500 * time.Millisecond}
	c, err := NewClientWithOptions("", nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	for action, want := range map[string]string{
		ActionConnect: operationTimeout, ActionReceive: "PT1.5S", ActionSend: operationTimeout,
		ActionPull: pullTimeout, ActionEnumerate: operationTimeout,
		ActionDelete: operationTimeout, ActionSignal: operationTimeout,
		ActionDisconnect: operationTimeout, ActionReconnect: operationTimeout,
	} {
		h := c.newRequest(action).Header
		if h.Locale == nil || h.DataLocale == nil || h.Locale.Lang != opts.Locale || h.DataLocale.Lang != opts.Locale {
			t.Errorf("%s failed to apply locale to both headers", action)
		}
		if h.OperationTimeout != want {
			t.Errorf("%s timeout = %s, want %s", action, h.OperationTimeout, want)
		}
	}
}

func TestOperationDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := transport.NewHTTPTransport()
		tr.Client().Transport = &MockTransport{RoundTripFunc: func(req *http.Request) (*http.Response, error) {
			_ = req.Body.Close()
			<-req.Context().Done()
			return nil, req.Context().Err()
		}}
		c := NewClient("https://example.test/wsman", tr)
		check := func(want time.Duration, call func() error) {
			t.Helper()
			start := time.Now()
			err := call()
			if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != want {
				t.Errorf("stalled request ended after %v, want %v: %v", time.Since(start), want, err)
			}
		}
		ctx := t.Context()
		epr := dummyEPR()
		check(65*time.Second, func() error { return c.Delete(ctx, epr) })
		check(6*time.Second, func() error {
			_, err := c.Receive(ctx, epr, "cmd")
			return err
		})
		check(8*time.Second, func() error {
			_, err := c.PullWithOptions(ctx, NsShell, "cursor", PullOptions{OperationTimeout: 3 * time.Second})
			return err
		})
		short, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
		defer cancel()
		check(300*time.Millisecond, func() error { return c.Delete(short, epr) })
		tr.Client().Timeout = 2 * time.Second
		check(2*time.Second, func() error { return c.Delete(ctx, epr) })
	})
}

func TestInvalidRequestOptions(t *testing.T) {
	for _, opts := range []RequestOptions{
		{Locale: "en_US"}, {DataLocale: "en\nUS"}, {Locale: " "},
		{ReceiveTimeout: -1}, {OperationTimeout: -1},
	} {
		if _, err := NewClientWithOptions("", nil, opts); err == nil {
			t.Errorf("accepted invalid settings %+v", opts)
		}
	}
}

func TestSOAPResponseSize(t *testing.T) {
	const envelope = `<Envelope xmlns="` + NsSoap + `"><Body/></Envelope>`
	tr := transport.NewHTTPTransport()
	c := NewClient("https://example.test/wsman", tr)
	reply := envelope + strings.Repeat(" ", 512000-len(envelope))
	tr.Client().Transport = &MockTransport{RoundTripFunc: func(req *http.Request) (*http.Response, error) {
		_ = req.Body.Close()
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(reply))}, nil
	}}
	if err := c.Delete(t.Context(), dummyEPR()); err != nil {
		t.Fatal(err)
	}
	reply += " "
	if err := c.Delete(t.Context(), dummyEPR()); !errors.Is(err, transport.ErrResponseTooLarge) {
		t.Fatalf("oversized reply: %v", err)
	}
}
