//go:build integration

package client_test

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/smnsjas/go-psrp/client"
	"github.com/smnsjas/go-psrp/wsman"
)

// TestWMIProcessStart requires WMI event access and a trusted HTTPS endpoint.
// It starts one short-lived command on the test server and unsubscribes on exit.
func TestWMIProcessStart(t *testing.T) {
	target := getIntegrationConfig(t)
	cfg := client.DefaultConfig()
	cfg.AuthType = client.AuthNTLM
	cfg.EnableCBT = true
	cfg.Username, cfg.Password = target.Username, target.Password
	cfg.Domain = os.Getenv("PSRP_TEST_DOMAIN")
	c, err := client.New(target.Server, cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	defer func() {
		if err := c.Close(ctx); err != nil {
			t.Errorf("closing WMI test client: %v", err)
		}
	}()
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	checkProcessStartEvent(t, c)
}

func checkProcessStartEvent(t *testing.T, c *client.Client) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	processID := func(script string) int32 {
		t.Helper()
		res, err := c.Execute(ctx, script)
		if err != nil {
			t.Fatal(err)
		}
		if res.HadErrors || len(res.Output) != 1 {
			t.Fatal("expected one process ID")
		}
		id, ok := res.Output[0].(int32)
		if !ok || id <= 0 {
			t.Fatal("invalid process ID")
		}
		return id
	}
	parent := processID("[int]$PID")
	query := fmt.Sprintf("SELECT * FROM Win32_ProcessStartTrace WHERE ParentProcessID = %d AND ProcessName = 'cmd.exe'", parent)
	sub, err := c.Subscribe(ctx, query, client.SubscribeOptions{
		Expires: time.Minute, PollInterval: 250 * time.Millisecond,
		PullOptions: wsman.PullOptions{MaxElements: 1, MaxTime: 2 * time.Second},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := sub.Close(); err != nil {
			t.Errorf("WMI unsubscribe: %v", err)
		}
	}()

	child := processID(`[int](Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" -ArgumentList '/d /c exit 0' -NoNewWindow -PassThru -Wait).Id`)
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case err := <-sub.Errors:
		t.Fatalf("WMI subscription ended before delivery: %v", err)
	case batch, ok := <-sub.Events:
		if !ok {
			t.Fatal("WMI subscription closed without an event")
		}
		// Each Pull requests a single event. Skip any delivery wrapper.
		d := xml.NewDecoder(bytes.NewReader(batch))
		for {
			tok, err := d.Token()
			if err != nil {
				t.Fatalf("reading WMI process event: %v", err)
			}
			start, ok := tok.(xml.StartElement)
			if !ok || start.Name.Local != "Win32_ProcessStartTrace" {
				continue
			}
			var event struct {
				ProcessID, ParentProcessID int32
				ProcessName                string
			}
			if err := d.DecodeElement(&event, &start); err != nil {
				t.Fatal(err)
			}
			if event.ProcessID != child || event.ParentProcessID != parent || event.ProcessName != "cmd.exe" {
				t.Fatal("event did not match the test process")
			}
			return
		}
	}
}
