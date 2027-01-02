package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrp/hvsock"
	"github.com/smnsjas/go-psrp/powershell"
	"github.com/smnsjas/go-psrp/wsman"
	"github.com/smnsjas/go-psrp/wsman/transport"
	"github.com/smnsjas/go-psrpcore/host"
	"github.com/smnsjas/go-psrpcore/runspace"
)

// Sentinel errors for common failure scenarios.
// Use errors.Is() to check for these conditions.
var (
	// ErrNotConnected is returned when an operation requires a connection
	// but Connect() has not been called or the connection was lost.
	ErrNotConnected = errors.New("client not connected")
)

// AuthType specifies the authentication mechanism.
type AuthType int

const (
	// AuthNegotiate negotiates Kerberos. If the default Kerberos configuration
	// is absent, explicit password credentials may use NTLM over
	// verified HTTPS. Use AuthKerberos to forbid fallback.
	AuthNegotiate AuthType = iota
	// AuthBasic uses HTTP Basic authentication.
	AuthBasic
	// AuthNTLM uses NTLM authentication (direct, not via SPNEGO).
	AuthNTLM
	// AuthKerberos uses Kerberos authentication only (no NTLM fallback).
	AuthKerberos
	// AuthDigest uses HTTP Digest authentication.
	AuthDigest
	// AuthCertificate authenticates with a TLS client certificate.
	AuthCertificate
)

// TransportType specifies the transport mechanism.
type TransportType int

const (
	// TransportWSMan uses WSMan (HTTP/HTTPS) transport.
	TransportWSMan TransportType = iota
	// TransportHvSocket uses Hyper-V Socket (PowerShell Direct) transport.
	TransportHvSocket
)

// Transport name string constants (for serialization/logging)
const (
	TransportNameWSMan    = "wsman"
	TransportNameHvSocket = "hvsocket"
	TransportNameUnknown  = "unknown"
)

// String returns a string representation of the transport type.
func (t TransportType) String() string {
	switch t {
	case TransportWSMan:
		return TransportNameWSMan
	case TransportHvSocket:
		return TransportNameHvSocket
	default:
		return TransportNameUnknown
	}
}

// CloseStrategy specifies how the client should be closed.
type CloseStrategy int

const (
	// CloseStrategyGraceful attempts to close the remote session cleanly.
	// It sends PSRP and WSMan close messages.
	CloseStrategyGraceful CloseStrategy = iota

	// CloseStrategyForce closes the client immediately without sending network messages.
	// Use this when the connection is known to be broken or responsiveness is required.
	CloseStrategyForce
)

// ReconnectPolicy configures automatic reconnection behavior.
type ReconnectPolicy struct {
	// Enabled activates automatic reconnection on transient failures.
	Enabled bool

	// MaxAttempts is the maximum number of automatic attempts per failed session.
	// Set to zero to keep trying until Close or a successful connection.
	MaxAttempts int

	// InitialDelay is the delay after the first failed attempt. The first
	// attempt starts as soon as the monitor detects an unhealthy session.
	InitialDelay time.Duration

	// MaxDelay is the maximum delay between reconnection attempts.
	// The cap includes jitter.
	MaxDelay time.Duration

	// Jitter adds randomness to delays to prevent thundering herd.
	// Value between 0.0 (no jitter) and 1.0 (up to 100% jitter).
	Jitter float64
}

// DefaultReconnectPolicy returns a sensible default reconnection policy.
func DefaultReconnectPolicy() ReconnectPolicy {
	return ReconnectPolicy{
		Enabled:      false, // Opt-in
		MaxAttempts:  5,
		InitialDelay: 1 * time.Second,
		MaxDelay:     30 * time.Second,
		Jitter:       0.2,
	}
}

// RetryPolicy configures command retry behavior for transient failures.
type RetryPolicy struct {
	// Enabled explicitly permits replay. Only use this for idempotent commands.
	Enabled bool

	// MaxAttempts is the maximum number of attempts including the first one.
	// Example: MaxAttempts=3 means 1 original execution + 2 retries.
	// Default: 3.
	MaxAttempts int

	// InitialDelay is the delay before the first retry.
	// Default: 100ms.
	InitialDelay time.Duration

	// MaxDelay is the maximum delay between retries, including jitter.
	// Default: 5s.
	MaxDelay time.Duration

	// Multiplier is the backoff multiplier.
	// Default: 2.0.
	Multiplier float64

	// Jitter adds randomness to backoff delay to prevent thundering herd.
	// Value is a factor (0.0-1.0). Example: 0.1 means ±10% variation.
	// Default: 0.1.
	Jitter float64

	// MaxDuration is the maximum total time for all retry attempts.
	// If set, retries stop when this duration expires regardless of MaxAttempts.
	// Zero means no duration limit.
	// Default: 0 (no limit).
	MaxDuration time.Duration
}

// DefaultRetryPolicy returns a conservative default retry policy.
func DefaultRetryPolicy() *RetryPolicy {
	return &RetryPolicy{
		Enabled:      true,
		MaxAttempts:  3,
		InitialDelay: 100 * time.Millisecond,
		MaxDelay:     5 * time.Second,
		Multiplier:   2.0,
		Jitter:       0.1, // 10% jitter to prevent thundering herd
	}
}

// Config holds configuration for a PSRP client.
type Config struct {
	// Host handles remote host calls. Nil uses the non-interactive core host.
	// Configure an interactive host only for trusted remote endpoints.
	// Workers share this host and may invoke it concurrently.
	Host host.Host

	// MaxOutputBytes bounds the total encoded records collected by Execute and recovery.
	// Zero selects 64 MiB. Use ExecuteStream to process larger results incrementally.
	MaxOutputBytes int64
	// MaxMessageBytes limits each reassembled PSRP object. Zero selects 64 MiB.
	MaxMessageBytes int

	// Port is the WinRM port (default: 5985 for HTTP, 5986 for HTTPS).
	Port int

	// UseTLS enables HTTPS transport.
	UseTLS bool

	// InsecureSkipVerify skips TLS certificate verification.
	// WARNING: Only use for testing.
	InsecureSkipVerify bool

	// Timeout bounds individual HTTP requests, reconnect attempts and waits
	// for an available runspace. Use a context deadline to bound an entire command.
	Timeout time.Duration

	// PipelineChannelTimeout bounds delivery to a full output stream.
	// Zero keeps the core default (five seconds). Drain all streams promptly.
	PipelineChannelTimeout time.Duration

	// PipelineChannelCapacity is the record capacity of each of seven pipeline
	// streams. Zero selects 100. This is independent of event subscriptions.
	PipelineChannelCapacity int

	// AuthType selects the authentication mechanism for both WSMan connections.
	AuthType AuthType

	// ClientCertificate is required for AuthCertificate. Keep the key and
	// chain immutable for the lifetime of the client. HTTPS proxies are
	// unsupported with this method. An HTTP CONNECT proxy is supported.
	ClientCertificate *tls.Certificate `json:"-"`

	// TLSRootCAs supplies trusted server roots. Nil uses system roots.
	TLSRootCAs *x509.CertPool `json:"-"`

	// Username for authentication.
	Username string

	// Password for authentication.
	Password string

	// Domain for NTLM authentication.
	Domain string

	// Kerberos specific settings
	// Realm is the Kerberos realm (optional, auto-detected from config if empty).
	Realm string
	// Krb5ConfPath is the path to krb5.conf (optional, defaults to /etc/krb5.conf).
	Krb5ConfPath string
	// KeytabPath is the path to the keytab file (optional).
	KeytabPath string
	// CCachePath is the path to the credential cache (optional).
	CCachePath string

	// TargetSPN is the Kerberos Service Principal Name (e.g., "HTTP/server.domain.com").
	// If empty, defaults to "WSMAN/<hostname>".
	TargetSPN string

	// Transport specifies the transport mechanism (WSMan or HvSocket).
	Transport TransportType

	// WSManConfig is an optional snapshot of the local WinRM client policy.
	// Start with wsman.DefaultClientConfig. No OS settings are read implicitly.
	WSManConfig *wsman.ClientConfig

	// WSManOptions controls SOAP timeouts and language tags. A supplied
	// WSManConfig takes precedence over WSManOptions.NetworkDelay.
	WSManOptions wsman.RequestOptions

	// HvSocketOptions controls PowerShell Direct authentication and socket I/O.
	HvSocketOptions hvsock.Options

	// VMID is the Hyper-V VM GUID (Required for TransportHvSocket).
	VMID string

	// ConfigurationName is the PowerShell configuration name (e.g., "Microsoft.Exchange").
	// If empty, defaults to "Microsoft.PowerShell".
	ConfigurationName string

	// ResourceURI is the full WSMan resource URI (overrides ConfigurationName).
	// Default: http://schemas.microsoft.com/powershell/Microsoft.PowerShell
	ResourceURI string

	// MaxRunspaces limits the number of concurrent pipeline executions.
	// Default: 1 (safe). Set to > 1 to enable concurrent execution if server supports it.
	// This replaces legacy MaxConcurrentCommands.
	MaxRunspaces int

	// MaxConcurrentCommands is deprecated. Use MaxRunspaces instead.
	MaxConcurrentCommands int

	// MaxQueueSize limits the number of commands waiting for a runspace.
	// Negative values allow unlimited waiting. Zero rejects waiting with ErrQueueFull.
	MaxQueueSize int

	// KeepAliveInterval specifies the interval for sending PSRP keepalive messages
	// (GET_AVAILABLE_RUNSPACES) to maintain session health and prevent timeouts.
	// If 0, keepalive is disabled.
	KeepAliveInterval time.Duration

	// KeepAliveTimeout bounds one PowerShell Direct query, including its write
	// and the matching reply. Zero selects 10 seconds.
	KeepAliveTimeout time.Duration

	// KeepAliveFailureLimit is the number of consecutive failed probes before
	// retiring a PowerShell Direct session. Zero selects three.
	KeepAliveFailureLimit int

	// IdleTimeout specifies the WSMan shell idle timeout as an ISO8601 duration string (e.g., "PT1H").
	// If empty, defaults to "PT30M" (30 minutes).
	// Only applies to WSMan transport.
	IdleTimeout string

	// RunspaceOpenTimeout specifies the maximum time to wait for a runspace to open.
	// If 0, defaults to 60 seconds.
	RunspaceOpenTimeout time.Duration

	// EnableCBT enables Channel Binding Tokens (CBT) for NTLM authentication.
	// When enabled, the client will include a CBT derived from the TLS server
	// certificate in NTLM authentication, protecting against NTLM relay attacks.
	// Requires HTTPS (UseTLS: true). Only applies to NTLM authentication.
	EnableCBT bool

	// Reconnect configures automatic reconnection behavior.
	// If Reconnect.Enabled is true, the client will attempt to reconnect
	// when the pool is broken (e.g., connection lost).
	// This handles pool-level recovery.
	Reconnect ReconnectPolicy

	// Retry configures command-level retry behavior for transient failures.
	// If nil, retry is disabled (default).
	// This handles transient network/transport errors during command execution.
	//
	// IMPORTANT: Retry assumes idempotent commands. Non-idempotent commands
	// with side effects may execute multiple times if retried.
	Retry *RetryPolicy

	// CircuitBreaker configures the circuit breaker to fail fast when server is down.
	// This prevents resource exhaustion by stopping requests after a threshold of failures.
	CircuitBreaker *CircuitBreakerPolicy

	// ProxyURL is the HTTP/HTTPS proxy server URL (e.g., "http://proxy.corp.com:8080").
	// Special values:
	//   - Empty string (default): uses environment variables (HTTP_PROXY, HTTPS_PROXY, NO_PROXY)
	//   - "direct": bypasses proxy entirely, ignoring environment variables
	// Only applies to WSMan transport.
	ProxyURL string
}

// LogValue implements slog.LogValuer to redact sensitive fields.
func (c Config) LogValue() slog.Value {
	// Common config fields
	attrs := []slog.Attr{
		slog.Int("Port", c.Port),
		slog.Bool("UseTLS", c.UseTLS),
		slog.Bool("InsecureSkipVerify", c.InsecureSkipVerify),
		slog.String("Timeout", c.Timeout.String()),
		slog.String("AuthType", fmt.Sprintf("%d", c.AuthType)),
		slog.String("Username", c.Username),
		slog.String("Password", "********"), // REDACTED
		slog.String("Domain", c.Domain),
		slog.String("Transport", c.Transport.String()),
		slog.String("VMID", c.VMID),
		slog.String("ConfigurationName", c.ConfigurationName),
		slog.String("ResourceURI", c.ResourceURI),
		slog.Int("MaxRunspaces", c.MaxRunspaces),
	}

	return slog.GroupValue(attrs...)
}

// IsHvSocket returns true if the client is using the HvSocket transport.
// It checks both the configuration and the active backend implementation.
func (c *Client) IsHvSocket() bool {
	return c.config.Transport == TransportHvSocket
}

// CircuitBreakerPolicy configures the failure threshold and recovery timeout.
type CircuitBreakerPolicy struct {
	// Enabled activates the circuit breaker.
	Enabled bool

	// FailureThreshold is the number of consecutive failures before opening the breaker.
	// Default: 5.
	FailureThreshold int

	// ResetTimeout is the duration to wait before testing the connection (Half-Open).
	// Default: 30s.
	ResetTimeout time.Duration

	// SuccessThreshold is the number of consecutive successes required in Half-Open
	// state before transitioning to Closed. Prevents premature recovery.
	// Default: 1.
	SuccessThreshold int

	// OnStateChange is called when the circuit breaker state changes.
	// Called asynchronously to prevent blocking.
	OnStateChange func(from, to CircuitState)

	// OnOpen is called when the circuit opens (too many failures).
	OnOpen func()

	// OnClose is called when the circuit closes (recovery successful).
	OnClose func()

	// OnHalfOpen is called when the circuit enters half-open state.
	OnHalfOpen func()
}

// DefaultCircuitBreakerPolicy returns sensible defaults.
func DefaultCircuitBreakerPolicy() *CircuitBreakerPolicy {
	return &CircuitBreakerPolicy{
		Enabled:          true,
		FailureThreshold: 5,
		ResetTimeout:     30 * time.Second,
		SuccessThreshold: 1, // Single success by default (backward compatible)
	}
}

// DefaultConfig returns a Config with sensible defaults.
func DefaultConfig() Config {
	return Config{
		Port:                  0, // choose the WinRM port from the effective scheme
		UseTLS:                true,
		Timeout:               120 * time.Second,
		AuthType:              AuthNegotiate,
		MaxRunspaces:          1,  // Default to safe serial execution
		MaxConcurrentCommands: 1,  // Deprecated
		MaxQueueSize:          -1, // Unbounded by default
		RunspaceOpenTimeout:   60 * time.Second,
		Reconnect:             DefaultReconnectPolicy(),
	}
}

func encodePowerShellScript(script string) string {
	u16 := utf16.Encode([]rune(script))
	buf := make([]byte, len(u16)*2)
	for i, u := range u16 {
		binary.LittleEndian.PutUint16(buf[i*2:], u)
	}
	return base64.StdEncoding.EncodeToString(buf)
}

// Client is a high-level PSRP client for executing PowerShell commands.
type Client struct {
	winrsReady      bool
	wsmanLifetime   context.Context
	wsmanCancel     context.CancelFunc
	wsmanOperations sync.WaitGroup

	mu sync.Mutex

	hostname string
	config   Config
	endpoint string

	transport *transport.HTTPTransport
	// wsman is the underlying WSMan client (for WSMan transport)
	wsman *wsman.Client
	// poolReader owns a separate authenticated connection for shell Receive.
	poolReader   *wsman.Client
	receiverDone chan struct{}

	lifecycle   sync.Mutex // serializes publication and teardown, independent of the state lock
	setupCancel context.CancelFunc
	session     context.Context
	endSession  context.CancelFunc
	jobs        map[string]*asyncJob

	// backend is the PSRP transport backend (WSMan or HvSocket).
	backend powershell.RunspaceBackend

	// backendFactory is an internal hook for testing to inject a mock backend.
	backendFactory func() (powershell.RunspaceBackend, error)

	// psrpPool is the PSRP RunspacePool state machine.
	psrpPool    *runspace.Pool
	poolID      uuid.UUID
	connected   bool
	closed      bool
	needsRepair bool
	closeDone   chan struct{}
	closeErr    error
	operations  sync.WaitGroup

	// Concurrency control
	semaphore       *poolSemaphore // Limits concurrent command execution
	commandGateOnce sync.Once
	commandGate     chan struct{} // Serialize command creation while allowing queued callers to cancel.

	// Logging
	slogLogger *slog.Logger

	// Keepalive management
	keepAliveCancel context.CancelFunc
	keepAliveWg     sync.WaitGroup

	// Automatic reconnection
	reconnectMgr *reconnectManager

	// Circuit Breaker (Fail Fast)
	circuitBreaker *CircuitBreaker

	// Security logging (NIST SP 800-92)
	securityLogger *SecurityLogger
}

// SessionState represents the serialized state of a client session
// needed for persistence and reconnection.
type SessionState struct {
	Transport   string   `json:"transport"`              // "wsman" or "hvsocket"
	PoolID      string   `json:"pool_uuid"`              // RunspacePool UUID
	SessionID   string   `json:"session_id"`             // PSRP Session ID (often same as PoolID)
	MessageID   int64    `json:"message_id"`             // Last used message ID
	RunspaceID  string   `json:"runspace_id,omitempty"`  // Connected Runspace ID (if any)
	PipelineIDs []string `json:"pipeline_ids,omitempty"` // Active pipeline IDs

	// WSMan specific
	Endpoint    string            `json:"endpoint,omitempty"`
	ResourceURI string            `json:"resource_uri,omitempty"`
	Locale      string            `json:"locale,omitempty"`
	DataLocale  string            `json:"data_locale,omitempty"`
	CommandIDs  map[string]string `json:"command_ids,omitempty"`
	ShellID     string            `json:"shell_id,omitempty"`

	// HvSocket specific
	VMID      string            `json:"vm_id,omitempty"`
	ServiceID string            `json:"service_id,omitempty"`
	OutputIDs map[string]string `json:"output_ids,omitempty"`
	// Deprecated: paths are rejected on load. Only opaque IDs can be recovered.
	OutputPaths map[string]string `json:"output_paths,omitempty"` // HvSocket file recovery paths
}

// SetSlogLogger sets the structured logger for the client and underlying components.
func (c *Client) SetSlogLogger(logger *slog.Logger) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.slogLogger = logger.With("component", "client")

	// Propagate to pool if already exists
	if c.psrpPool != nil {
		// Ignore error - pool may already be opened, logger will just not be set
		_ = c.psrpPool.SetSlogLogger(logger) //nolint:errcheck // Best-effort logging config
	}
}

// logf logs a debug message if a logger is configured.
func (c *Client) logf(format string, v ...interface{}) {
	c.mu.Lock()
	logger := c.slogLogger
	c.mu.Unlock()

	if logger != nil {
		logger.Debug(fmt.Sprintf(format, v...))
	}
}

// ensureLogger initializes the logger from environment variables if not already set.
func (c *Client) ensureLogger() {
	if c.slogLogger != nil {
		return
	}

	var level slog.Level
	envLevel := os.Getenv("PSRP_LOG_LEVEL")
	envDebug := os.Getenv("PSRP_DEBUG")

	const logLevelDebug = "debug"
	if envLevel != "" {
		switch strings.ToLower(envLevel) {
		case logLevelDebug:
			level = slog.LevelDebug
		case "info":
			level = slog.LevelInfo
		case "warn":
			level = slog.LevelWarn
		case "error":
			level = slog.LevelError
		default:
			// Invalid level, default to debug if debug flag is set, else ignore
			if envDebug != "" {
				level = slog.LevelDebug
			} else {
				return
			}
		}
	} else if envDebug != "" {
		level = slog.LevelDebug
	} else {
		return
	}

	// Use default logger if already configured (respects -quiet, -logfile, etc.)
	// Only create fallback if default has no handler configured
	defaultLogger := slog.Default()
	if defaultLogger.Enabled(context.Background(), level) {
		c.slogLogger = defaultLogger
	} else {
		// Fallback: create minimal stderr logger (for library consumers without CLI)
		c.slogLogger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
			Level: level,
		}))
	}
}

// logInfo logs an informational message (normal operations).
func (c *Client) logInfo(format string, v ...interface{}) {
	c.mu.Lock()
	logger := c.slogLogger
	c.mu.Unlock()

	if logger != nil {
		logger.Info(fmt.Sprintf(format, v...))
	}
}

// logWarn logs a warning message (potential issues, recoverable).
func (c *Client) logWarn(format string, v ...interface{}) {
	c.mu.Lock()
	logger := c.slogLogger
	c.mu.Unlock()

	if logger != nil {
		logger.Warn(fmt.Sprintf(format, v...))
	}
}

// logError logs an error message (failures that affect function).
func (c *Client) logError(format string, v ...interface{}) {
	c.mu.Lock()
	logger := c.slogLogger
	c.mu.Unlock()

	if logger != nil {
		logger.Error(fmt.Sprintf(format, v...))
	}
}

// CreateWorker creates a new independent client for parallel operations.
// This ensures each worker runs in its own RunspacePool with its own Authentication Context,
// avoiding WinRM "Shared Shell" errors and Auth Loop race conditions.
func (c *Client) CreateWorker() (*Client, error) {
	worker, err := New(c.hostname, c.config)
	if err != nil {
		return nil, err
	}
	worker.backendFactory = c.backendFactory
	return worker, nil
}

// CloseIdleConnections closes any idle connections in the underlying transport.
func (c *Client) CloseIdleConnections() {
	c.mu.Lock()
	backend := c.backend
	c.mu.Unlock()

	if backend == nil {
		return
	}

	// Dynamic check for CloseIdleConnections support in backend
	type idleCloser interface {
		CloseIdleConnections()
	}

	if closer, ok := backend.(idleCloser); ok {
		closer.CloseIdleConnections()
	}
}

// Endpoint returns the WinRM endpoint URL.
func (c *Client) Endpoint() string {
	return c.endpoint
}

// Connect establishes a connection to the remote server.
func (c *Client) Connect(ctx context.Context) error {
	// Wrap connection logic in Circuit Breaker
	// If the circuit is open, this will return ErrCircuitOpen immediately.
	// We use c.circuitBreaker if it exists (it should, initialized in New).
	// But check for nil just in case (e.g. malformed test setup).
	if c.circuitBreaker == nil {
		return c.connectInternal(ctx)
	}

	return c.circuitBreaker.Execute(func() error {
		return c.connectInternal(ctx)
	})
}

// IsConnected returns true if the client is connected.
func (c *Client) IsConnected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.closed && (c.connectionHealthyLocked() || c.winrsReady)
}

// State returns the current connection state of the underlying RunspacePool.
func (c *Client) State() runspace.State {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.psrpPool == nil {
		return runspace.StateBeforeOpen
	}
	return c.psrpPool.State()
}

// HealthStatus represents the high-level health of the client connection.
type HealthStatus string

const (
	HealthHealthy   HealthStatus = "Healthy"
	HealthDegraded  HealthStatus = "Degraded"  // Connected but busy or experiencing issues
	HealthUnhealthy HealthStatus = "Unhealthy" // Disconnected, Broken, or Closed
	HealthUnknown   HealthStatus = "Unknown"   // Initializing or unknown state
)

// Health returns the current high-level health status of the client.
func (c *Client) Health() HealthStatus {
	c.mu.Lock()
	pool, connected, closed := c.psrpPool, c.connected && !c.needsRepair, c.closed
	c.mu.Unlock()
	if closed || (!connected && pool != nil && pool.State() != runspace.StateBeforeOpen) {
		return HealthUnhealthy
	}
	if pool == nil {
		return HealthUnknown
	}

	state := pool.State()
	switch state {
	case runspace.StateOpened:
		// For backends without dispatch loops (WSMan), availability tracking doesn't apply.
		// If the pool is Opened, it's healthy.
		// For backends with dispatch loops (HvSocket), check availability.
		c.mu.Lock()
		backend := c.backend
		c.mu.Unlock()

		if backend != nil && !backend.SupportsPSRPKeepalive() {
			// WSMan: Opened = Healthy (availability not tracked via dispatch loop)
			return HealthHealthy
		}

		// HvSocket: Check availability
		// If AvailableRunspaces > 0, we can accept new commands immediately.
		// If 0, we are busy (Degraded).
		count := pool.AvailableRunspaces()
		if count > 0 {
			return HealthHealthy
		}
		return HealthDegraded
	case runspace.StateBeforeOpen, runspace.StateOpening, runspace.StateConnecting:
		return HealthUnknown
	default: // Closed, Broken, disconnected
		return HealthUnhealthy
	}
}

// RunspaceUtilization returns the current runspace pool utilization statistics.
// Returns (available, total) where:
//   - available: runspaces ready for new pipelines
//   - total: maximum runspaces configured for this pool
//
// For HvSocket backends, availability is tracked via RUNSPACE_AVAILABILITY messages.
// For WSMan backends, availability tracking is not supported (always returns 0, total).
func (c *Client) RunspaceUtilization() (available, total int) {
	c.mu.Lock()
	pool := c.psrpPool
	c.mu.Unlock()

	if pool == nil {
		return 0, 0
	}

	available, total = pool.RunspaceUtilization()
	return available, total
}

// Result represents the result of a PowerShell command execution.
// All PowerShell output streams are supported.
type Result struct {
	// Output contains deserialized objects from the pipeline output stream.
	// Each element is a Go type: string, int32, int64, bool, float64,
	// *serialization.PSObject, []interface{}, map[string]interface{}, etc.
	Output []interface{}

	// Errors contains deserialized ErrorRecord objects from the error stream.
	// Populated when PowerShell writes to the error stream (non-terminating errors).
	Errors []interface{}

	// Warnings contains deserialized warning messages from Write-Warning.
	Warnings []interface{}

	// Verbose contains deserialized verbose messages from Write-Verbose.
	Verbose []interface{}

	// Debug contains deserialized debug messages from Write-Debug.
	Debug []interface{}

	// Progress contains deserialized progress records from Write-Progress.
	Progress []interface{}

	// Information contains deserialized information records from Write-Information.
	Information []interface{}

	// HadErrors is true if any error records were received or the pipeline failed.
	HadErrors bool
}

// ShellID returns the identifier of the underlying shell.
// Returns empty string if not connected.
func (c *Client) ShellID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.backend == nil {
		return ""
	}
	return c.backend.ShellID()
}

// SetSessionID sets the WSMan SessionID (useful for testing session persistence).
func (c *Client) SetSessionID(sessionID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.wsman != nil {
		c.wsman.SetSessionID(sessionID)
		if c.poolReader != nil {
			c.poolReader.SetSessionID(sessionID)
		}
	}
}

// PoolID returns the PSRP RunspacePool ID.
func (c *Client) PoolID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.poolID.String()
}

// SetPoolID sets the PSRP RunspacePool ID (must be called before Connect/Reconnect).
func (c *Client) SetPoolID(poolID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.connected || c.setupCancel != nil || c.closed {
		return errors.New("cannot change pool ID after setup begins")
	}
	id, err := parseID(poolID)
	if err != nil {
		return err
	}
	c.poolID = id
	return nil
}
