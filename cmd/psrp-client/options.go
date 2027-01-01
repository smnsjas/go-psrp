package main

import (
	"flag"
	"fmt"
	"math"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrp/client"
	"github.com/smnsjas/go-psrp/hvsock"
	"github.com/smnsjas/go-psrp/wsman"
	"github.com/smnsjas/go-psrp/wsman/auth"
	"github.com/smnsjas/go-psrpcore/pipeline"
)

const onWindows = runtime.GOOS == "windows"

type options struct {
	server                              string
	username                            string
	password                            string
	script                              string
	useTLS                              bool
	port                                int
	insecure                            bool
	timeout                             time.Duration
	openTimeout                         time.Duration
	channelTimeout                      time.Duration
	channelCapacity                     int
	wsmanOptions                        wsman.RequestOptions
	hvOptions                           hvsock.Options
	useNTLM                             bool
	useKerberos                         bool
	realm                               string
	krb5Conf                            string
	ccache                              string
	spn                                 string
	useHvSocket                         bool
	vmID                                string
	subscribe                           string
	subscription                        client.SubscribeOptions
	blockOnOverflow                     bool
	domain                              string
	doDisconnect                        bool
	reconnectShellID                    string
	sessionID                           string
	poolID                              string
	listSessions                        bool
	cleanupSessions                     bool
	recoverCommandID                    string
	asyncExec                           bool
	saveSession                         string
	restoreSession                      string
	logLevel                            string
	keepAlive                           time.Duration
	keepAliveTimeout                    time.Duration
	keepAliveFailures                   int
	idleTimeout                         string
	enableCBT                           bool
	testConcurrency                     int
	maxRunspaces                        int
	idempotent                          bool
	retryAttempts                       int
	retryDelay                          time.Duration
	retryMaxDelay                       time.Duration
	retryMaxDuration                    time.Duration
	breakerThreshold                    int
	breakerTimeout                      time.Duration
	copyFile                            string
	fetchFile                           string
	verifyChecksum                      bool
	chunkSize                           int
	noOverwrite                         bool
	concurrency                         int
	autoReconnect                       bool
	useCmd                              bool
	proxyURL                            string
	testBatch                           int
	testSingle                          int
	benchInput                          int
	logFile                             string
	logFormat                           string
	quiet                               bool
	logRotateMaxSize                    int
	logRotateMaxFiles                   int
	configName                          string
	transferSource, transferDestination string
}

func (o *options) register(flags *flag.FlagSet) {
	flags.StringVar(&o.server, "server", "", "Trusted WinRM hostname or absolute URL")
	flags.StringVar(&o.username, "user", "", "Username for authentication")
	flags.StringVar(&o.password, "pass", "", "Password (use PSRP_PASSWORD env var instead)")
	flags.StringVar(&o.script, "script", "", "PowerShell script to execute")
	flags.BoolVar(&o.useTLS, "tls", true, "Use certificate-verified HTTPS by default (port 5986)")
	flags.IntVar(&o.port, "port", 0, "WinRM port (default: 5985 for HTTP, 5986 for HTTPS)")
	flags.BoolVar(&o.insecure, "insecure", false, "Skip TLS certificate verification")
	flags.DurationVar(&o.timeout, "timeout", 120*time.Second, "Operation timeout including connection setup")
	flags.DurationVar(&o.openTimeout, "open-timeout", time.Minute, "Maximum time to open the runspace")
	flags.DurationVar(&o.channelTimeout, "channel-timeout", 0, "Wait for space in a full pipeline output channel (default 5s)")
	flags.IntVar(&o.channelCapacity, "channel-capacity", 0, "Queued records per pipeline stream (default 100)")
	flags.StringVar(&o.wsmanOptions.Locale, "locale", "", "WSMan message language tag (default en-US)")
	flags.StringVar(&o.wsmanOptions.DataLocale, "data-locale", "", "WSMan data formatting language tag (defaults to -locale)")
	flags.DurationVar(&o.wsmanOptions.OperationTimeout, "wsman-operation-timeout", 0, "WSMan server operation budget (default 60s)")
	flags.DurationVar(&o.wsmanOptions.ReceiveTimeout, "wsman-receive-timeout", 0, "Time for one WSMan Receive poll (default 1s)")
	flags.BoolVar(&o.useNTLM, "ntlm", false, "Use NTLM authentication")
	flags.BoolVar(&o.useKerberos, "kerberos", false, "Use Kerberos authentication")
	flags.StringVar(&o.realm, "realm", "", "Kerberos realm (e.g., EXAMPLE.COM)")
	flags.StringVar(&o.krb5Conf, "krb5conf", "", "Path to krb5.conf file")
	flags.StringVar(&o.ccache, "ccache", "", "Path to Kerberos credential cache (e.g. /tmp/krb5cc_1000)")
	flags.StringVar(&o.spn, "spn", "", "Service Principal Name for Kerberos (e.g., HTTP/server.domain.com)")

	// HvSocket (PowerShell Direct) flags
	flags.BoolVar(&o.useHvSocket, "hvsocket", false, "Use Hyper-V Socket (PowerShell Direct) transport")
	flags.DurationVar(&o.hvOptions.AuthTimeout, "hv-auth-timeout", 0, "PowerShell Direct timeout per authentication stage (default 10s)")
	flags.DurationVar(&o.hvOptions.ReplyIdleTimeout, "hv-reply-idle-timeout", 0, "Gap allowed in unterminated broker replies (default 250ms)")
	flags.BoolVar(&o.hvOptions.RequireReplyTerminator, "hv-require-terminator", false, "Require NUL-terminated broker replies")
	flags.DurationVar(&o.hvOptions.ReadIdleTimeout, "hv-read-idle-timeout", 0, "PowerShell Direct raw read timeout (default disabled)")
	flags.DurationVar(&o.hvOptions.WriteTimeout, "hv-write-timeout", 0, "PowerShell Direct packet write timeout (default 30s)")
	flags.StringVar(&o.vmID, "vmid", "", "VM GUID for HvSocket connection")
	flags.StringVar(&o.configName, "configname", "", "PowerShell configuration name (e.g. Microsoft.Exchange)")

	flags.StringVar(&o.subscribe, "subscribe", "", "WQL query to subscribe to (e.g. 'SELECT * FROM Win32_ProcessStartTrace')")
	flags.IntVar(&o.subscription.EventBuffer, "event-buffer", 0, "Queued XML batches per subscription (default 100)")
	flags.IntVar(&o.subscription.ErrorBuffer, "event-error-buffer", 0, "Queued subscription errors (default 10)")
	flags.DurationVar(&o.subscription.PullTimeout, "event-pull-timeout", 0, "Client deadline per event poll (default 45s)")
	flags.IntVar(&o.subscription.PullOptions.MaxElements, "event-max-elements", 0, "Requested events per Pull response (default 100)")
	flags.DurationVar(&o.subscription.PullOptions.MaxTime, "event-max-time", 0, "Server wait for events per Pull (default 5s)")
	flags.DurationVar(&o.subscription.PullOptions.OperationTimeout, "event-operation-timeout", 0, "WSMan operation timeout per Pull (default 20s)")
	flags.BoolVar(&o.blockOnOverflow, "event-block", false, "Pause polling when the event buffer fills instead of dropping new batches")
	flags.StringVar(&o.domain, "domain", ".", "Domain for HvSocket auth (use '.' for local accounts)")

	// Session persistence flags
	flags.BoolVar(&o.doDisconnect, "disconnect", false, "Disconnect from shell after execution (instead of closing)")
	flags.StringVar(&o.reconnectShellID, "reconnect", "", "Reconnect to existing ShellID")
	flags.StringVar(&o.sessionID, "sessionid", "", "Explicit SessionID (uuid:...) for testing persistence")
	flags.StringVar(&o.poolID, "poolid", "", "Original PSRP pool UUID for reconnection")
	flags.BoolVar(&o.listSessions, "list-sessions", false, "List disconnected sessions on server")
	flags.BoolVar(&o.cleanupSessions, "cleanup", false, "Cleanup (remove) disconnected sessions (used with -list-sessions)")
	flags.StringVar(&o.recoverCommandID, "recover", "", "Recover a PSRP pipeline UUID from -restore-session")
	flags.BoolVar(&o.asyncExec, "async", false, "Start command and disconnect immediately (fire-and-forget)")
	flags.StringVar(&o.saveSession, "save-session", "", "Save state with -async, -disconnect or -restore-session")
	flags.StringVar(&o.restoreSession, "restore-session", "", "Restore session state from file")
	flags.StringVar(&o.logLevel, "loglevel", "", "Log level: debug, info, warn, error (empty = no logging)")
	flags.DurationVar(&o.keepAlive, "keepalive", 0, "Keepalive interval (e.g. 30s). 0 to disable.")
	flags.DurationVar(&o.keepAliveTimeout, "keepalive-timeout", 0, "PowerShell Direct probe timeout including reply (default 10s)")
	flags.IntVar(&o.keepAliveFailures, "keepalive-failures", 0, "Consecutive failed probes before closing the session (default 3)")
	flags.StringVar(&o.idleTimeout, "idle-timeout", "", "WSMan shell idle timeout (ISO8601 duration, e.g. PT1H, PT30M)")
	flags.BoolVar(&o.enableCBT, "cbt", false, "Enable Channel Binding Tokens (CBT) for NTLM (Extended Protection)")
	flags.IntVar(&o.testConcurrency, "test-concurrency", 0, "Test the semaphore with N concurrent built-in commands")
	flags.IntVar(&o.maxRunspaces, "max-runspaces", 1, "Max concurrent pipelines (default: 1)")
	// Retry flags
	flags.BoolVar(&o.idempotent, "idempotent", false, "Confirm the script is safe to replay when command retries are enabled")
	flags.IntVar(&o.retryAttempts, "retry-attempts", 0, "Max command retry attempts (default: 0 = disabled)")
	flags.DurationVar(&o.retryDelay, "retry-delay", 100*time.Millisecond, "Initial retry delay")
	flags.DurationVar(&o.retryMaxDelay, "retry-max-delay", 5*time.Second, "Max retry delay")
	flags.DurationVar(&o.retryMaxDuration, "retry-max-duration", 0, "Max total retry duration (0 = unlimited)")

	// Circuit Breaker flags
	flags.IntVar(&o.breakerThreshold, "breaker-threshold", 5, "Circuit Breaker failure threshold (0 to disable)")
	flags.DurationVar(&o.breakerTimeout, "breaker-timeout", 30*time.Second, "Circuit Breaker reset timeout")

	// File transfer flags
	flags.StringVar(&o.copyFile, "copy", "", "Copy local file to remote (format: local=>remote, e.g. /tmp/file.txt=>C:\\Temp\\file.txt)")
	flags.StringVar(&o.fetchFile, "fetch", "", "Fetch remote file to local (format: remote=>local, e.g. C:\\Temp\\file.txt=>/tmp/file.txt)")
	flags.BoolVar(&o.verifyChecksum, "verify", false, "Verify file transfer with SHA256 checksum")
	flags.IntVar(&o.chunkSize, "chunk-size", 0, "File transfer chunk size in bytes (0 = default: 262144 WSMan, 1048576 HvSocket)")
	flags.BoolVar(&o.noOverwrite, "no-overwrite", false, "Fail if destination file already exists")
	flags.IntVar(&o.concurrency, "concurrency", 0, "Max file transfer concurrency (0 = default: uploads 4 WSMan or 2 HvSocket, downloads 1)")

	flags.BoolVar(&o.autoReconnect, "auto-reconnect", false, "Enable automatic reconnection on failures")
	flags.BoolVar(&o.useCmd, "cmd", false, "Use WinRS (cmd.exe) instead of PowerShell for command execution")
	flags.StringVar(&o.proxyURL, "proxy", "", "HTTP proxy URL (e.g., http://proxy:8080). Use 'direct' to bypass proxy.")
	flags.IntVar(&o.testBatch, "test-batch", 0, "Send N test strings via SendInputBatch (for testing multi-stream send)")
	flags.IntVar(&o.testSingle, "test-single", 0, "Send N test strings via SendInput one at a time (for comparison)")
	flags.IntVar(&o.benchInput, "bench-input", 0, "Benchmark: send N items both ways and compare timing")

	// Enhanced logging flags
	flags.StringVar(&o.logFile, "logfile", "", "Write logs to file (in addition to stderr unless -quiet)")
	flags.StringVar(&o.logFormat, "logformat", "text", "Log output format: text or json")
	flags.BoolVar(&o.quiet, "quiet", false, "Suppress stderr logging (only log to file)")
	flags.IntVar(&o.logRotateMaxSize, "logrotate-max-size", 10, "Max size per log file in MiB (must be positive)")
	flags.IntVar(&o.logRotateMaxFiles, "logrotate-max-files", 5, "Max log backups to keep (zero keeps only the active file)")
}

func (o *options) validate() int {
	for _, check := range []func() int{
		o.validateLogging, o.validateRetry, o.validateTransportOptions, o.validateSubscription, o.validateConnection,
		o.validateSession, o.validateInputs, o.validateCommands, o.validateAsync, o.validateModes, o.validateTransfer,
	} {
		if status := check(); status != 0 {
			return status
		}
	}
	return 0
}

func (o *options) validateLogging() int {
	if o.logRotateMaxSize <= 0 || int64(o.logRotateMaxSize) > math.MaxInt64/(1024*1024) || o.logRotateMaxFiles < 0 {
		fmt.Fprintln(os.Stderr, "Invalid log rotation settings: size must be positive and backup count nonnegative")
		return 2
	}
	o.logLevel = strings.ToLower(o.logLevel)
	if _, ok := logLevels[o.logLevel]; o.logLevel != "" && !ok {
		fmt.Fprintln(os.Stderr, "Invalid log level: use debug, info, warn or error")
		return 2
	}
	return 0
}

func (o *options) validateSubscription() int {
	if o.blockOnOverflow {
		o.subscription.OverflowPolicy = client.EventOverflowBlock
	}
	if o.subscribe == "" && o.subscription != (client.SubscribeOptions{}) {
		fmt.Fprintln(os.Stderr, "Event delivery options require -subscribe")
		return 2
	}
	if err := o.subscription.Validate(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	return 0
}

func (o *options) validateTransportOptions() int {
	switch {
	case o.channelCapacity < 0 || o.channelCapacity > pipeline.MaxChannelCapacity:
		fmt.Fprintf(os.Stderr, "Pipeline channel capacity must be between 0 and %d\n", pipeline.MaxChannelCapacity)
	case o.openTimeout < 0 || o.channelTimeout < 0:
		fmt.Fprintln(os.Stderr, "Open and channel timeouts must be nonnegative")
	case min(o.keepAlive, o.keepAliveTimeout) < 0 || o.keepAliveFailures < 0:
		fmt.Fprintln(os.Stderr, "Keepalive settings must be nonnegative")
	case !o.useHvSocket && (o.hvOptions != (hvsock.Options{}) || o.keepAliveTimeout != 0 || o.keepAliveFailures != 0):
		fmt.Fprintln(os.Stderr, "PowerShell Direct options require -hvsocket")
	case o.useHvSocket && o.wsmanOptions != (wsman.RequestOptions{}):
		fmt.Fprintln(os.Stderr, "WSMan locale and timeout options cannot be used with -hvsocket")
	default:
		for _, err := range []error{o.hvOptions.Validate(), o.wsmanOptions.Validate()} {
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 2
			}
		}
		return 0
	}
	return 2
}

func (o *options) validateRetry() int {
	if o.timeout <= 0 || o.retryAttempts < 0 || o.retryDelay < 0 || o.retryMaxDelay < o.retryDelay || o.retryMaxDuration < 0 {
		fmt.Fprintln(os.Stderr, "Invalid operation timeout or retry settings")
		return 2
	}
	if o.retryAttempts > 0 && (!o.idempotent || !o.synchronousScript() || o.streamsInput()) {
		fmt.Fprintln(os.Stderr, "-retry-attempts requires a synchronous PowerShell -script and -idempotent")
		return 2
	}
	return 0
}

func (o *options) validateConnection() int {
	if o.useHvSocket && (o.useCmd || o.subscribe != "") {
		fmt.Fprintln(os.Stderr, "-cmd and -subscribe require WSMan")
		return 2
	}
	if o.vmID != "" && !o.useHvSocket {
		fmt.Fprintln(os.Stderr, "-vmid requires -hvsocket")
		return 2
	}
	if o.useNTLM && o.useKerberos {
		fmt.Fprintln(os.Stderr, "Choose one authentication method")
		return 2
	}
	if o.ccache != "" && onWindows {
		fmt.Fprintln(os.Stderr, "-ccache is unavailable with Windows SSPI")
		return 2
	}
	return 0
}

func (o *options) validateSession() int {
	if o.cleanupSessions && !o.listSessions {
		fmt.Fprintln(os.Stderr, "-cleanup requires -list-sessions")
		return 2
	}
	if (o.reconnectShellID == "") != (o.poolID == "") {
		fmt.Fprintln(os.Stderr, "-reconnect and -poolid must be supplied together")
		return 2
	}
	if o.listSessions && (o.useHvSocket || o.reconnectShellID != "" || o.restoreSession != "") {
		fmt.Fprintln(os.Stderr, "-list-sessions requires a new WSMan connection")
		return 2
	}
	if o.restoreSession != "" && (o.reconnectShellID != "" || o.poolID != "" || o.sessionID != "" || o.useCmd) {
		fmt.Fprintln(os.Stderr, "-restore-session supplies the session identifiers for a PowerShell connection")
		return 2
	}
	if o.recoverCommandID != "" && o.restoreSession == "" {
		fmt.Fprintln(os.Stderr, "-recover requires -restore-session")
		return 2
	}
	return 0
}

func (o *options) streamsInput() bool {
	return o.testBatch > 0 || o.testSingle > 0
}

func (o *options) synchronousScript() bool {
	return o.script != "" && !o.useCmd && !o.asyncExec
}

func (o *options) validateInputs() int {
	if o.benchInput < 0 || o.testBatch < 0 || o.testSingle < 0 || (o.testBatch > 0 && o.testSingle > 0) {
		fmt.Fprintln(os.Stderr, "Invalid stream input counts")
		return 2
	}
	if o.streamsInput() && (!o.synchronousScript() || o.testConcurrency != 0) {
		fmt.Fprintln(os.Stderr, "-test-batch and -test-single require a synchronous PowerShell -script")
		return 2
	}
	if o.testConcurrency < 0 || (o.testConcurrency > 0 && (o.useCmd || o.script != "")) {
		fmt.Fprintln(os.Stderr, "-test-concurrency runs its own PowerShell commands")
		return 2
	}
	return 0
}

func (o *options) validateCommands() int {
	if o.useCmd && (o.doDisconnect || o.reconnectShellID != "") {
		fmt.Fprintln(os.Stderr, "-cmd does not support PowerShell session disconnect or reconnect")
		return 2
	}
	if o.useCmd && (o.benchInput > 0 || o.subscribe != "" || o.script == "") {
		fmt.Fprintln(os.Stderr, "-cmd requires a -script and cannot run a PowerShell benchmark or subscription")
		return 2
	}
	return 0
}

func (o *options) validateAsync() int {
	if o.saveSession != "" && !o.asyncExec && !o.doDisconnect && o.restoreSession == "" {
		fmt.Fprintln(os.Stderr, "-save-session requires -async, -disconnect or -restore-session")
		return 2
	}
	if o.asyncExec && (o.script == "" || o.saveSession == "" || o.useCmd || o.recoverCommandID != "" || o.restoreSession != "" || o.testConcurrency != 0) {
		fmt.Fprintln(os.Stderr, "-async requires a PowerShell -script and -save-session")
		return 2
	}
	return 0
}

func (o *options) validateModes() int {
	transfer := o.copyFile != "" || o.fetchFile != ""
	if transfer && ((o.copyFile != "" && o.fetchFile != "") || o.useCmd || o.asyncExec || o.listSessions || o.recoverCommandID != "") {
		fmt.Fprintln(os.Stderr, "Choose a single file transfer operation")
		return 2
	}
	if o.operationCount() > 1 || (o.listSessions && (o.doDisconnect || o.saveSession != "")) {
		fmt.Fprintln(os.Stderr, "Choose one operation")
		return 2
	}
	return 0
}

func (o *options) validateTransfer() int {
	if o.copyFile == "" && o.fetchFile == "" {
		return 0
	}
	spec := o.copyFile
	if spec == "" {
		spec = o.fetchFile
	}
	var ok bool
	o.transferSource, o.transferDestination, ok = strings.Cut(spec, "=>")
	if !ok || strings.TrimSpace(o.transferSource) == "" || strings.TrimSpace(o.transferDestination) == "" {
		fmt.Fprintln(os.Stderr, "Use -copy 'local=>remote' or -fetch 'remote=>local'")
		return 2
	}
	chunkLimit, workerLimit := 262144, 16
	if o.useHvSocket {
		chunkLimit, workerLimit = 1048576, 2
	}
	if o.chunkSize < 0 || o.chunkSize > chunkLimit || o.concurrency < 0 || o.concurrency > workerLimit {
		fmt.Fprintf(os.Stderr, "Invalid transfer settings. Chunk size limit is %d bytes and concurrency limit is %d.\n", chunkLimit, workerLimit)
		return 2
	}
	return 0
}

func (o *options) operationCount() int {
	modes := 0
	for _, selected := range []bool{
		o.listSessions, o.copyFile != "" || o.fetchFile != "", o.subscribe != "",
		o.benchInput > 0, o.recoverCommandID != "", o.script != "" || o.testConcurrency > 0,
	} {
		if selected {
			modes++
		}
	}
	return modes
}

func (o *options) validateTarget() int {
	// The target comes from the caller and is checked against restored state.
	if o.server == "" && !o.useHvSocket {
		fmt.Fprintln(os.Stderr, "Error: -server is required (or use -hvsocket with -vmid)")
		return 2
	}
	if o.useHvSocket && o.vmID == "" {
		fmt.Fprintln(os.Stderr, "Error: -vmid is required when using -hvsocket")
		return 2
	}
	if o.username == "" && !auth.SupportsSSO() {
		fmt.Fprintln(os.Stderr, "Error: -user is required (SSO not supported on this platform)")
		return 2
	}
	return 0
}

func (o *options) loadSession() (*client.SessionState, int) {
	var state *client.SessionState
	if o.restoreSession != "" {
		loaded, err := client.LoadState(o.restoreSession)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Could not load a valid session state file")
			return nil, 1
		}
		state = loaded
		if o.recoverCommandID != "" {
			id, err := uuid.Parse(o.recoverCommandID)
			if err != nil {
				fmt.Fprintln(os.Stderr, "-recover must be a PSRP pipeline UUID")
				return nil, 2
			}
			o.recoverCommandID = id.String()
			if !slices.ContainsFunc(state.PipelineIDs, func(saved string) bool { return strings.EqualFold(saved, o.recoverCommandID) }) {
				fmt.Fprintln(os.Stderr, "The pipeline UUID is missing from the saved session")
				return nil, 2
			}
		} else if o.operationCount() == 0 {
			switch len(state.PipelineIDs) {
			case 0:
			case 1:
				o.recoverCommandID = state.PipelineIDs[0]
			default:
				fmt.Fprintln(os.Stderr, "Select a saved pipeline UUID using -recover:")
				for _, id := range state.PipelineIDs {
					fmt.Fprintln(os.Stderr, id)
				}
				return nil, 2
			}
		}
	}
	if o.saveSession != "" && !o.asyncExec && !o.doDisconnect && o.recoverCommandID == "" {
		fmt.Fprintln(os.Stderr, "-save-session requires -disconnect, -async, or recovery")
		return nil, 2
	}

	return state, 0
}
