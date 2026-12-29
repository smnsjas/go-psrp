package main

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/smnsjas/go-psrp/client"
	"github.com/smnsjas/go-psrp/internal/log"
)

func (o *options) clientConfig(pass, detectedCache string) client.Config {
	// Build configuration
	cfg := client.DefaultConfig()
	cfg.Username = o.username
	cfg.Password = pass
	cfg.UseTLS = o.useTLS
	cfg.InsecureSkipVerify = o.insecure
	cfg.Timeout = o.timeout
	cfg.RunspaceOpenTimeout = o.openTimeout
	cfg.PipelineChannelTimeout = o.channelTimeout
	cfg.PipelineChannelCapacity = o.channelCapacity
	cfg.WSManOptions = o.wsmanOptions
	cfg.HvSocketOptions = o.hvOptions
	cfg.KeepAliveInterval = o.keepAlive
	cfg.KeepAliveTimeout = o.keepAliveTimeout
	cfg.KeepAliveFailureLimit = o.keepAliveFailures
	cfg.IdleTimeout = o.idleTimeout
	cfg.EnableCBT = o.enableCBT
	cfg.MaxRunspaces = o.maxRunspaces
	cfg.Reconnect.Enabled = o.autoReconnect
	cfg.ProxyURL = o.proxyURL

	// Configure Retry Policy
	if o.retryAttempts > 0 {
		cfg.Retry = client.DefaultRetryPolicy()
		cfg.Retry.MaxAttempts = o.retryAttempts
		if o.retryDelay > 0 {
			cfg.Retry.InitialDelay = o.retryDelay
		}
		if o.retryMaxDelay > 0 {
			cfg.Retry.MaxDelay = o.retryMaxDelay
		}
		if o.retryMaxDuration > 0 {
			cfg.Retry.MaxDuration = o.retryMaxDuration
		}
		fmt.Printf("Command Retry: Enabled (attempts=%d, delay=%v, max=%v, duration=%v)\n",
			cfg.Retry.MaxAttempts, cfg.Retry.InitialDelay, cfg.Retry.MaxDelay, cfg.Retry.MaxDuration)
	}

	// Configure Circuit Breaker with event logging
	if o.breakerThreshold > 0 {
		cfg.CircuitBreaker = client.DefaultCircuitBreakerPolicy()
		cfg.CircuitBreaker.FailureThreshold = o.breakerThreshold
		cfg.CircuitBreaker.ResetTimeout = o.breakerTimeout
		cfg.CircuitBreaker.OnStateChange = func(from, to client.CircuitState) {
			fmt.Printf("[CircuitBreaker] State changed: %s -> %s\n", from, to)
		}
		cfg.CircuitBreaker.OnOpen = func() {
			fmt.Println("[CircuitBreaker] OPEN - failing fast until timeout")
		}
		cfg.CircuitBreaker.OnHalfOpen = func() {
			fmt.Println("[CircuitBreaker] HALF-OPEN - probing...")
		}
		cfg.CircuitBreaker.OnClose = func() {
			fmt.Println("[CircuitBreaker] CLOSED - recovered!")
		}
		fmt.Printf("Circuit Breaker: Enabled (threshold=%d, timeout=%v)\n",
			cfg.CircuitBreaker.FailureThreshold, cfg.CircuitBreaker.ResetTimeout)
	} else {
		cfg.CircuitBreaker = &client.CircuitBreakerPolicy{Enabled: false}
		fmt.Println("Circuit Breaker: Disabled")
	}

	// Kerberos settings apply to both AuthNegotiate (default) and explicit -kerberos
	cfg.Realm = o.realm
	cfg.Krb5ConfPath = o.krb5Conf
	cfg.CCachePath = detectedCache
	if cfg.Realm == "" {
		cfg.Realm = os.Getenv("PSRP_REALM")
	}
	if cfg.Krb5ConfPath == "" {
		cfg.Krb5ConfPath = os.Getenv("KRB5_CONFIG")
	}
	cfg.TargetSPN = o.spn

	// Override auth type if explicit flag set
	if o.useKerberos {
		cfg.AuthType = client.AuthKerberos
	} else if o.useNTLM {
		cfg.AuthType = client.AuthNTLM
	}
	// Default is AuthNegotiate (set by DefaultConfig)

	cfg.Port = o.port

	// HvSocket transport
	if o.useHvSocket {
		cfg.Transport = client.TransportHvSocket
		cfg.VMID = o.vmID
		cfg.Domain = o.domain
	}

	// Apply ConfigurationName if provided (applies to both WSMan and HvSocket)
	cfg.ConfigurationName = o.configName

	return cfg
}

func (o *options) configureLogging() (func() error, error) {
	if o.logLevel == "" {
		return func() error { return nil }, nil
	}
	var output io.Writer = os.Stderr
	closeLog := func() error { return nil }
	path := o.logFile
	if path == "" {
		path = os.Getenv("PSRP_LOG_FILE")
	}
	if path != "" {
		maxSize := int64(o.logRotateMaxSize) * 1024 * 1024
		file, err := log.NewRotatingFile(path, maxSize, o.logRotateMaxFiles)
		if err != nil {
			return nil, err
		}
		closeLog = file.Close
		output = file
		if !o.quiet {
			output = io.MultiWriter(os.Stderr, file)
		}
	} else if o.quiet {
		output = io.Discard
	}

	format := o.logFormat
	if envFormat := os.Getenv("PSRP_LOG_FORMAT"); format == "text" && envFormat != "" {
		format = envFormat
	}
	opts := &slog.HandlerOptions{Level: parseLogLevel(o.logLevel)}
	var handler slog.Handler
	if strings.EqualFold(format, "json") {
		handler = slog.NewJSONHandler(output, opts)
	} else {
		handler = slog.NewTextHandler(output, opts)
	}
	previous := slog.Default()
	slog.SetDefault(slog.New(log.NewRedactingHandler(handler)))
	return func() error {
		slog.SetDefault(previous)
		return closeLog()
	}, nil
}

func parseLogLevel(level string) slog.Level {
	switch strings.ToLower(level) {
	case "debug":
		return slog.LevelDebug
	case "info":
		return slog.LevelInfo
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelDebug
	}
}
