package client

import (
	"context"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/smnsjas/go-psrpcore/runspace"
)

const (
	testUsername    = "testuser"
	testPassword    = "testpass"
	testWindowsGOOS = "windows"
	testWSEndpoint  = "https://testserver:5986/wsman"
)

// TestConfig_Defaults verifies default configuration values.
func TestConfig_Defaults(t *testing.T) {
	cfg := DefaultConfig()

	if cfg.Port != 0 {
		t.Errorf("Port = %d, want automatic selection", cfg.Port)
	}
	if !cfg.UseTLS {
		t.Error("UseTLS should be true by default")
	}
	if cfg.Timeout != 120*time.Second {
		t.Errorf("Timeout = %v, want 120s", cfg.Timeout)
	}
}

// TestConfig_HTTPS verifies HTTPS configuration.
func TestConfig_HTTPS(t *testing.T) {
	cfg := DefaultConfig()
	cfg.UseTLS = true

	if cfg.Port != 0 {
		// The final URL selects the default port.
		t.Errorf("Port = %d, want automatic selection", cfg.Port)
	}
}

// TestConfig_Validate verifies configuration validation.
func TestConfig_Validate(t *testing.T) {
	tests := []struct {
		name    string
		cfg     Config
		wantErr bool
	}{
		{
			name:    "valid basic auth",
			cfg:     Config{Username: testUsername, Password: testPassword},
			wantErr: false,
		},
		{
			name:    "missing username",
			cfg:     Config{Password: testPassword},
			wantErr: true,
		},
		{
			name:    "missing password",
			cfg:     Config{Username: testUsername},
			wantErr: true,
		},
		{
			name:    "empty credentials require native SSO",
			cfg:     Config{},
			wantErr: runtime.GOOS != testWindowsGOOS,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.Validate()
			if (err != nil) != tt.wantErr {
				t.Errorf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

// TestNewClient_Basic verifies basic client creation.
func TestNewClient_Basic(t *testing.T) {
	cfg := DefaultConfig()
	cfg.AuthType = AuthBasic
	cfg.Username = testUsername
	cfg.Password = testPassword

	client, err := New("testserver", cfg)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	if client == nil {
		t.Error("client is nil")
	}

	if client.Endpoint() != testWSEndpoint {
		t.Errorf("Endpoint = %q, want %q", client.Endpoint(), testWSEndpoint)
	}
}

// TestNewClient_HTTPS verifies HTTPS client creation.
func TestNewClient_HTTPS(t *testing.T) {
	cfg := DefaultConfig()
	cfg.AuthType = AuthBasic
	cfg.Username = testUsername
	cfg.Password = testPassword
	cfg.UseTLS = true
	cfg.Port = 5986

	client, err := New("testserver", cfg)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	if client.Endpoint() != testWSEndpoint {
		t.Errorf("Endpoint = %q, want %q", client.Endpoint(), testWSEndpoint)
	}
}

// TestClient_Close verifies client close is idempotent.
func TestClient_Close(t *testing.T) {
	cfg := DefaultConfig()
	cfg.AuthType = AuthBasic
	cfg.Username = testUsername
	cfg.Password = testPassword

	client, err := New("testserver", cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Close should not panic even without connection
	err = client.Close(context.Background())
	if err != nil {
		t.Errorf("Close failed: %v", err)
	}

	// Second close should also succeed
	err = client.Close(context.Background())
	if err != nil {
		t.Errorf("Second Close failed: %v", err)
	}
}

// TestDefaultConfig_MaxConcurrent verifies MaxConcurrentCommands default.
func TestDefaultConfig_MaxConcurrent(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.MaxConcurrentCommands != 1 {
		t.Errorf("MaxConcurrentCommands = %d, want 1", cfg.MaxConcurrentCommands)
	}
}

// TestSemaphoreAcquireRelease tests semaphore behavior using channels directly.
func TestSemaphoreAcquireRelease(t *testing.T) {
	// Simulate semaphore with capacity 2
	sem := make(chan struct{}, 2)

	// Acquire 2 slots
	sem <- struct{}{}
	sem <- struct{}{}

	// Try to acquire a third slot with timeout (should fail)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	select {
	case sem <- struct{}{}:
		t.Fatal("should not be able to acquire 3rd slot when capacity is 2")
	case <-ctx.Done():
		// Expected - semaphore is full
	}

	// Release one slot
	<-sem

	// Now we should be able to acquire
	select {
	case sem <- struct{}{}:
		// Success
	case <-time.After(50 * time.Millisecond):
		t.Fatal("should be able to acquire after release")
	}
}

// TestSaveLoadState verifies session state persistence.
func TestSaveLoadState(t *testing.T) {
	const vmID = "7670090e-58ff-46a0-926c-28aa8b3d4a37"
	const configuration = "Microsoft.PowerShell"

	tmpDir := t.TempDir()
	path := tmpDir + "/session.json"

	// Create a dummy client with some state
	cfg := DefaultConfig()
	cfg.AuthType = AuthBasic
	cfg.Username = testUsername
	cfg.Password = testPassword
	client, err := New("testserver", cfg)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	client.poolID = [16]byte{1, 2, 3, 4, 1, 2, 3, 4, 1, 2, 3, 4, 1, 2, 3, 4} // Dummy GUID
	client.psrpPool = runspace.New(&DummyReadWriter{}, client.poolID)
	client.psrpPool.SetMessageID(123)

	// Manually set properties for serialization test
	client.config.Transport = TransportHvSocket
	client.config.VMID = vmID
	client.config.ConfigurationName = configuration

	// Save
	if err := client.SaveState(path); err != nil {
		t.Fatalf("SaveState failed: %v", err)
	}

	// Verify file mode (should be 0600)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat failed: %v", err)
	}
	if runtime.GOOS != testWindowsGOOS && info.Mode().Perm() != 0600 {
		t.Errorf("File permission = %v, want 0600", info.Mode().Perm())
	}

	// Load
	state, err := LoadState(path)
	if err != nil {
		t.Fatalf("LoadState failed: %v", err)
	}

	// Verify content
	if state.Transport != "hvsocket" {
		t.Errorf("Transport = %q, want hvsocket", state.Transport)
	}
	if state.PoolID != "01020304-0102-0304-0102-030401020304" {
		t.Errorf("PoolID = %q, want 01020304-0102-0304-0102-030401020304", state.PoolID)
	}
	if state.MessageID != 123 {
		t.Errorf("MessageID = %d, want 123", state.MessageID)
	}
	if state.VMID != vmID {
		t.Errorf("VMID = %q, want %q", state.VMID, vmID)
	}
	if state.ServiceID != configuration {
		t.Errorf("ServiceID = %q, want %q", state.ServiceID, configuration)
	}
}

// TestClient_ShellID verifies the ShellID accessor.
func TestClient_ShellID(t *testing.T) {
	cfg := DefaultConfig()
	cfg.AuthType = AuthBasic
	cfg.Username = testUsername
	cfg.Password = testPassword

	client, err := New("testserver", cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Without backend, should return empty string
	if got := client.ShellID(); got != "" {
		t.Errorf("ShellID without backend = %q, want empty", got)
	}
}

// TestClient_PoolID verifies PoolID accessor.
func TestClient_PoolID(t *testing.T) {
	cfg := DefaultConfig()
	cfg.AuthType = AuthBasic
	cfg.Username = testUsername
	cfg.Password = testPassword

	client, err := New("testserver", cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Initial pool ID is nil UUID
	if got := client.PoolID(); got != "00000000-0000-0000-0000-000000000000" {
		t.Errorf("PoolID = %q, want nil UUID", got)
	}
}

// TestClient_SetPoolID verifies SetPoolID setter.
func TestClient_SetPoolID(t *testing.T) {
	cfg := DefaultConfig()
	cfg.AuthType = AuthBasic
	cfg.Username = testUsername
	cfg.Password = testPassword

	client, err := New("testserver", cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Set valid pool ID
	validID := "12345678-1234-5678-1234-567812345678"
	if err := client.SetPoolID(validID); err != nil {
		t.Errorf("SetPoolID failed: %v", err)
	}

	if got := client.PoolID(); got != validID {
		t.Errorf("PoolID after set = %q, want %q", got, validID)
	}

	// Set invalid pool ID
	if err := client.SetPoolID("invalid-uuid"); err == nil {
		t.Error("expected error for invalid UUID")
	}
}

// TestClient_IsConnected verifies IsConnected status.
func TestClient_IsConnected(t *testing.T) {
	cfg := DefaultConfig()
	cfg.AuthType = AuthBasic
	cfg.Username = testUsername
	cfg.Password = testPassword

	client, err := New("testserver", cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Not connected initially
	if client.IsConnected() {
		t.Error("expected IsConnected = false initially")
	}
}
