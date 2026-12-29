package main

import (
	"flag"
	"testing"
	"time"

	"github.com/smnsjas/go-psrp/client"
)

const hvSocketFlag = "-hvsocket"

func parseTransportFlags(t *testing.T, args ...string) options {
	t.Helper()
	var o options
	f := flag.NewFlagSet(t.Name(), flag.ContinueOnError)
	o.register(f)
	if err := f.Parse(args); err != nil {
		t.Fatal(err)
	}
	return o
}

func TestWSManFlagRouting(t *testing.T) {
	o := parseTransportFlags(t, "-open-timeout", "90s", "-channel-timeout", "2m",
		"-locale", "fr-FR", "-data-locale", "fr-CA", "-wsman-operation-timeout", "75s", "-wsman-receive-timeout", "4s")
	if o.validateTransportOptions() != 0 {
		t.Fatal("valid WSMan options rejected")
	}
	cfg := o.clientConfig("", "")
	if cfg.RunspaceOpenTimeout != 90*time.Second || cfg.PipelineChannelTimeout != 2*time.Minute ||
		cfg.WSManOptions.Locale != "fr-FR" || cfg.WSManOptions.DataLocale != "fr-CA" ||
		cfg.WSManOptions.OperationTimeout != 75*time.Second || cfg.WSManOptions.ReceiveTimeout != 4*time.Second {
		t.Fatal("WSMan options did not reach the client")
	}

}

func TestHvSocketFlagRouting(t *testing.T) {
	o := parseTransportFlags(t, hvSocketFlag, "-hv-auth-timeout", "25s", "-hv-write-timeout", "50s",
		"-hv-require-terminator", "-hv-read-idle-timeout", "6m")
	if o.validateTransportOptions() != 0 {
		t.Fatal("valid HvSocket options rejected")
	}
	cfg := o.clientConfig("", "")
	if cfg.Transport != client.TransportHvSocket || cfg.HvSocketOptions.AuthTimeout != 25*time.Second ||
		cfg.HvSocketOptions.WriteTimeout != 50*time.Second || cfg.HvSocketOptions.ReadIdleTimeout != 6*time.Minute ||
		!cfg.HvSocketOptions.RequireReplyTerminator {
		t.Fatal("HvSocket options did not reach the client")
	}
}

func TestEventFlagRouting(t *testing.T) {
	o := parseTransportFlags(t, "-subscribe", "query", "-event-block", "-event-buffer", "128",
		"-event-error-buffer", "8", "-event-pull-timeout", "55s")
	if o.validateSubscription() != 0 || o.subscription.OverflowPolicy != client.EventOverflowBlock ||
		o.subscription.EventBuffer != 128 || o.subscription.ErrorBuffer != 8 || o.subscription.PullTimeout != 55*time.Second {
		t.Fatal("invalid subscription options")
	}
}

func TestRejectMismatchedTransportFlags(t *testing.T) {
	for _, args := range [][]string{
		{hvSocketFlag, "-locale", "en-GB"},
		{"-hv-auth-timeout", "1s"},
		{hvSocketFlag, "-hv-require-terminator", "-hv-reply-idle-timeout", "200ms"},
		{"-channel-timeout", "-1s"},
		{"-wsman-operation-timeout", "-2s"},
		{"-event-block"},
		{"-subscribe", "query", "-event-buffer", "-5"},
	} {
		o := parseTransportFlags(t, args...)
		if o.validateTransportOptions() == 0 && o.validateSubscription() == 0 {
			t.Errorf("accepted %v", args)
		}
	}
}
