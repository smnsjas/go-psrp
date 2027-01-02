package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/smnsjas/go-psrp/wsman"
	"github.com/smnsjas/go-psrp/wsman/transport"
)

// MockHTTPTransport for client package tests
type MockHTTPTransport struct {
	RoundTripFunc func(req *http.Request) (*http.Response, error)
}

func (m *MockHTTPTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return m.RoundTripFunc(req)
}

func (m *MockHTTPTransport) CloseIdleConnections() {}
func (m *MockHTTPTransport) Client() *http.Client  { return &http.Client{} }

func TestSubscribe_Lifecycle(t *testing.T) {
	// This test simulates the full loop: Subscribe -> Pull (Event) -> Pull (Empty) -> Close (Unsubscribe)

	step := 0
	unsubscribes := 0
	mock := &MockHTTPTransport{
		RoundTripFunc: func(req *http.Request) (*http.Response, error) {
			bodyBytes, _ := io.ReadAll(req.Body)
			body := string(bodyBytes)

			// Helper to return success XML
			returnOK := func(respBody string) (*http.Response, error) {
				return &http.Response{
					StatusCode: 200,
					Body:       io.NopCloser(strings.NewReader(respBody)),
				}, nil
			}

			if strings.Contains(body, "<wse:Subscribe ") {
				if !strings.Contains(body, "<wse:Expires>PT1H</wse:Expires>") {
					t.Error("Subscribe did not send the requested one-hour expiry")
				}
				return returnOK(`
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wse="http://schemas.xmlsoap.org/ws/2004/08/eventing">
  <s:Body>
    <wse:SubscribeResponse>
      <EnumerationContext xmlns="` + wsman.NsEnumeration + `">ctx-1</EnumerationContext>
      <wse:SubscriptionManager>
          <a:Address xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing">http://mgr</a:Address>
      </wse:SubscriptionManager>
    </wse:SubscribeResponse>
  </s:Body>
</s:Envelope>`)
			} else if strings.Contains(body, "<wsen:Pull ") {
				step++
				if step == 1 {
					// First pull: Return an event
					return returnOK(`
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsen="http://schemas.xmlsoap.org/ws/2004/09/enumeration">
  <s:Body>
    <wsen:PullResponse>
      <wsen:EnumerationContext>ctx-2</wsen:EnumerationContext>
      <wsen:Items><Event>Hello</Event></wsen:Items>
    </wsen:PullResponse>
  </s:Body>
</s:Envelope>`)
				} else {
					// Subsequent pulls: Empty (wait)
					return returnOK(`
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsen="http://schemas.xmlsoap.org/ws/2004/09/enumeration">
  <s:Body>
    <wsen:PullResponse>
      <wsen:EnumerationContext>ctx-2</wsen:EnumerationContext>
      <wsen:Items/>
    </wsen:PullResponse>
  </s:Body>
</s:Envelope>`)
				}
			} else if strings.Contains(body, "Unsubscribe") {
				unsubscribes++
				return returnOK("")
			}

			return nil, fmt.Errorf("unexpected request: %s", body)
		},
	}

	cfg := Config{
		Username: testUsername,
		Password: testPassword,
		AuthType: AuthBasic,
	}
	c, err := New("https://server", cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	// Inject Mock Transport
	// Create a real HTTPTransport wrapping our mock RoundTripper
	tr := transport.NewHTTPTransport()
	// We can't insert RoundTripper into transport directly via exported methods easily usually?
	// transport.NewHTTPTransport creates a client.
	// We need to inject our mock as the transport of the client?
	// transport.Client().Transport = mock
	tr.Client().Transport = mock

	// Set on wsman client
	c.wsman.SetTransport(tr)

	// Subscribe with VERY fast poll interval
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sub, err := c.Subscribe(ctx, "query", SubscribeOptions{PollInterval: 10 * time.Millisecond, Expires: time.Hour})
	if err != nil {
		// If Subscribe failed, print why
		t.Fatalf("Subscribe: %v", err)
	}
	defer func() { _ = sub.Close() }()

	assertSubscriptionEvent(t, sub)

	cancel()
	select {
	case <-sub.done:
	case <-time.After(time.Second):
		t.Fatal("subscription did not finish after caller cancellation")
	}
	// Close converges with caller cancellation and reports the cleanup result.
	err = sub.Close()
	if err != nil {
		t.Errorf("Close failed: %v", err)
	}
	if unsubscribes != 1 {
		t.Fatalf("Unsubscribe requests = %d, want 1", unsubscribes)
	}
}

func assertSubscriptionEvent(t *testing.T, sub *EventSubscription) {
	t.Helper()
	select {
	case ev := <-sub.Events:
		if !strings.Contains(string(ev), "Hello") {
			t.Errorf("Expected 'Hello' event, got %s", ev)
		}
	case err := <-sub.Errors:
		t.Errorf("Unexpected error: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("Timeout waiting for event")
	}
}

func TestSubscribe_InputValidation(t *testing.T) {
	cfg := Config{
		Username: testUsername,
		Password: testPassword,
		AuthType: AuthBasic,
	}
	c, _ := New("https://server", cfg)

	// Huge query
	hugeQuery := strings.Repeat("A", 20000)
	_, err := c.Subscribe(context.Background(), hugeQuery)
	if err == nil {
		t.Error("Expected error for huge query, got nil")
	} else if !strings.Contains(err.Error(), "query too long") {
		t.Errorf("Expected 'query too long' error, got: %v", err)
	}
}

func TestSubscribeOptionsValidation(t *testing.T) {
	var defaults SubscribeOptions
	if err := defaults.Validate(); err != nil || defaults != (SubscribeOptions{}) {
		t.Fatalf("Validate should accept and preserve zero defaults, got %+v, %v", defaults, err)
	}
	for name, opt := range map[string]SubscribeOptions{
		"oversize resource URI":   {ResourceURI: strings.Repeat("x", 2049)},
		"negative expiry":         {Expires: -time.Second},
		"negative poll interval":  {PollInterval: -time.Second},
		"negative event capacity": {EventBuffer: -1},
		"negative error capacity": {ErrorBuffer: -1},
		"oversize event capacity": {EventBuffer: 65537},
		"oversize error capacity": {ErrorBuffer: 65537},
		"negative pull timeout":   {PullTimeout: -time.Second},
		"negative max elements":   {PullOptions: wsman.PullOptions{MaxElements: -1}},
		"negative max time":       {PullOptions: wsman.PullOptions{MaxTime: -time.Second}},
		"negative server timeout": {PullOptions: wsman.PullOptions{OperationTimeout: -time.Second}},
		"unknown overflow policy": {OverflowPolicy: 99},
	} {
		t.Run(name, func(t *testing.T) {
			if err := opt.Validate(); err == nil {
				t.Fatal("Validate accepted invalid options")
			}
			_, err := new(Client).Subscribe(t.Context(), "query", opt)
			if err == nil || errors.Is(err, ErrNotConnected) {
				t.Fatalf("expected validation before connecting, got %v", err)
			}
		})
	}
}

func TestSubscribeRejectsExcessivePullTimer(t *testing.T) {
	opt := SubscribeOptions{PullOptions: wsman.PullOptions{OperationTimeout: math.MaxUint32*time.Millisecond - 5*time.Second}}
	if err := opt.Validate(); err != nil {
		t.Fatalf("Pull should fit the default delay: %v", err)
	}
	// A longer network allowance must fail before opening a subscription.
	c := &Client{config: Config{WSManOptions: wsman.RequestOptions{NetworkDelay: 6 * time.Second}}}
	if _, err := c.Subscribe(t.Context(), "query", opt); err == nil || errors.Is(err, ErrNotConnected) {
		t.Fatalf("expected Pull timer validation before connecting: %v", err)
	}
}

// subscribeWithPull uses a real WSMan client with a scripted HTTP peer.
func subscribeWithPull(t *testing.T, opts SubscribeOptions, delay time.Duration, pull func(context.Context, string) (string, error)) *EventSubscription {
	t.Helper()
	c, err := New("https://server", Config{
		Username: testUsername, Password: testPassword, AuthType: AuthBasic,
		WSManOptions: wsman.RequestOptions{NetworkDelay: delay},
	})
	if err != nil {
		t.Fatal(err)
	}
	tr := transport.NewHTTPTransport()
	tr.Client().Transport = &MockHTTPTransport{RoundTripFunc: func(req *http.Request) (*http.Response, error) {
		data, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		var response string
		switch body := string(data); {
		case strings.Contains(body, "<wse:Subscribe "):
			response = `<SubscribeResponse xmlns="` + wsman.NsEventing + `"><EnumerationContext xmlns="` + wsman.NsEnumeration + `">ctx</EnumerationContext>
				<SubscriptionManager><Address xmlns="` + wsman.NsAddressing + `">http://mgr</Address></SubscriptionManager></SubscribeResponse>`
		case strings.Contains(body, "<wsen:Pull "):
			items, err := pull(req.Context(), body)
			if err != nil {
				return nil, err
			}
			response = `<PullResponse xmlns="` + wsman.NsEnumeration + `"><Items>` + items + `</Items></PullResponse>`
		case strings.Contains(body, "Unsubscribe"):
			response = "<UnsubscribeResponse/>"
		default:
			return nil, fmt.Errorf("unexpected request: %s", body)
		}
		envelope := `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body>` + response + "</s:Body></s:Envelope>"
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(envelope))}, nil
	}}
	c.wsman.SetTransport(tr)
	sub, err := c.Subscribe(t.Context(), "query", opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := sub.Close(); err != nil {
			t.Error(err)
		}
		if err := c.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	return sub
}

func TestSubscribeDropNewestCountsBatchesWithFullErrorQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pulls := 0
		opts := SubscribeOptions{PollInterval: time.Second, EventBuffer: 1, ErrorBuffer: 1}
		sub := subscribeWithPull(t, opts, 0, func(context.Context, string) (string, error) {
			pulls++
			return fmt.Sprintf("<Event>%d</Event><Event/>", pulls), nil
		})
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if err := sub.Close(); err != nil {
			t.Fatal(err)
		}
		if n := sub.DroppedBatches(); n != 2 {
			t.Fatalf("dropped %d batches, want 2", n)
		}
		if len(sub.Events) != 1 || string(<-sub.Events) != "<Event>1</Event><Event/>" {
			t.Fatal("expected only the first XML batch")
		}
		if len(sub.Errors) != 1 || !errors.Is(<-sub.Errors, ErrEventBufferFull) {
			t.Fatal("expected just one overflow warning")
		}
	})
}

func TestSubscribeBlockResumesAndStopsOnClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pulls := 0
		opts := SubscribeOptions{PollInterval: time.Second, EventBuffer: 1, OverflowPolicy: EventOverflowBlock}
		sub := subscribeWithPull(t, opts, 0, func(context.Context, string) (string, error) {
			pulls++
			return fmt.Sprintf("<Event>%d</Event>", pulls), nil
		})
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if pulls != 2 || string(<-sub.Events) != "<Event>1</Event>" {
			t.Fatal("expected polling to pause while delivering the second batch")
		}
		synctest.Wait()
		if pulls != 3 {
			t.Fatalf("expected third pull after making room, got %d pulls", pulls)
		}
		start := time.Now()
		if err := sub.Close(); err != nil || time.Since(start) != 0 {
			t.Fatalf("Close did not interrupt blocked delivery immediately: %v", err)
		}
		if string(<-sub.Events) != "<Event>2</Event>" || sub.DroppedBatches() != 0 {
			t.Fatal("second batch was not preserved")
		}
		if err, ok := <-sub.Errors; ok {
			t.Fatalf("unexpected shutdown error: %v", err)
		}
	})
}

func TestSubscribePullTimeout(t *testing.T) {
	longPoll := wsman.PullOptions{OperationTimeout: time.Minute}
	maxPoll := wsman.PullOptions{OperationTimeout: math.MaxUint32*time.Millisecond - 500*time.Millisecond}
	for _, tt := range []struct {
		name  string
		opts  SubscribeOptions
		delay time.Duration
		want  time.Duration
	}{
		{"default operation plus network delay", SubscribeOptions{}, 0, 25 * time.Second},
		{"custom network delay", SubscribeOptions{}, 750 * time.Millisecond, 20750 * time.Millisecond},
		{"maximum timer with minimum delay", SubscribeOptions{PullOptions: maxPoll}, 500 * time.Millisecond, 45 * time.Second},
		{"default client cap", SubscribeOptions{PullOptions: longPoll}, 0, 45 * time.Second},
		{"configured client cap", SubscribeOptions{PullTimeout: 51 * time.Second, PullOptions: longPoll}, 0, 51 * time.Second},
		{"earlier expiry", SubscribeOptions{Expires: 9 * time.Second}, 0, 7 * time.Second},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sub := subscribeWithPull(t, tt.opts, tt.delay, func(ctx context.Context, _ string) (string, error) {
					deadline, ok := ctx.Deadline()
					if !ok || time.Until(deadline) != tt.want {
						t.Errorf("pull timeout = %v, want %v", time.Until(deadline), tt.want)
					}
					<-ctx.Done()
					return "", ctx.Err()
				})
				if cap(sub.Events) != 100 || cap(sub.Errors) != 10 {
					t.Fatal("unexpected default queue sizes")
				}
				err, ok := <-sub.Errors
				if tt.opts.Expires != 0 {
					if ok {
						t.Fatalf("unexpected error at subscription expiry: %v", err)
					}
				} else if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("expected Pull deadline error, got %v", err)
				}
			})
		})
	}
}

func TestSubscribePullRequest(t *testing.T) {
	for _, tt := range []struct {
		name                       string
		pull                       wsman.PullOptions
		elements, maxTime, timeout string
	}{
		{"defaults", wsman.PullOptions{}, "100", "PT5S", "PT20S"},
		{"custom", wsman.PullOptions{MaxElements: 12, MaxTime: 1500 * time.Millisecond, OperationTimeout: 8 * time.Second}, "12", "PT1.5S", "PT8S"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				opts := SubscribeOptions{PullTimeout: 9 * time.Second, PullOptions: tt.pull}
				sub := subscribeWithPull(t, opts, 0, func(ctx context.Context, body string) (string, error) {
					deadline, ok := ctx.Deadline()
					if !ok || time.Until(deadline) != opts.PullTimeout {
						t.Error("unexpected client deadline")
					}
					for tag, value := range map[string]string{
						"wsen:MaxElements": tt.elements, "wsen:MaxTime": tt.maxTime, "w:OperationTimeout": tt.timeout,
					} {
						want := fmt.Sprintf("<%s>%s</%s>", tag, value, tag)
						if strings.Count(body, want) != 1 {
							t.Errorf("expected one %s in %s", want, body)
						}
					}
					return "<Event/>", nil
				})
				if _, ok := <-sub.Events; !ok {
					t.Fatal("no event delivered")
				}
			})
		})
	}
}
