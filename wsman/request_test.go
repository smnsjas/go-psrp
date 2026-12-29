package wsman

import (
	"testing"
	"time"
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
		{ActionSignal, "", shellLocale},
		{ActionPull, pullTimeout, ""},
		{ActionSubscribe, standard, ""},
		{ActionUnsubscribe, standard, ""},
		{ActionEnumerate, standard, ""},
		{ActionDelete, "", ""},
		{ActionDisconnect, "", ""},
		{ActionReconnect, "", ""},
	} {
		t.Run(tc.action, func(t *testing.T) {
			h := c.newRequest(tc.action).Header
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
