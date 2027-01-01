// Command psrp-client is an example PowerShell Remoting client.
//
// Password can be provided via:
//   - -pass flag (least secure, visible in process list)
//   - PSRP_PASSWORD environment variable (recommended)
//   - stdin prompt (if neither flag nor env var is set)
//
// Usage:
//
//	psrp-client -server <hostname> -user <username> -script <command>
//
// Examples:
//
//	# Using environment variable (recommended)
//	export PSRP_PASSWORD='secret'
//	psrp-client -server myserver -user admin -script "Get-Process"
//
//	# Using stdin prompt
//	psrp-client -server myserver -user admin -script "Get-Process"
//	Password: ********
//
//	# Using flag (not recommended, visible in process list)
//	psrp-client -server myserver -user admin -pass secret -script "Get-Process"
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/smnsjas/go-psrp/client"
	"github.com/smnsjas/go-psrp/wsman/auth"
	"github.com/smnsjas/go-psrpcore/serialization"
	"golang.org/x/term"
)

// formatBytes converts bytes to human-readable format (KB, MB, GB).
func formatBytes(bytes int64) string {
	const (
		KB = 1024
		MB = KB * 1024
		GB = MB * 1024
	)

	switch {
	case bytes >= GB:
		return fmt.Sprintf("%.2f GB", float64(bytes)/GB)
	case bytes >= MB:
		return fmt.Sprintf("%.2f MB", float64(bytes)/MB)
	case bytes >= KB:
		return fmt.Sprintf("%.2f KB", float64(bytes)/KB)
	default:
		return fmt.Sprintf("%d bytes", bytes)
	}
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) (status int) {
	flags := flag.NewFlagSet("psrp-client", flag.ContinueOnError)
	var o options
	o.register(flags)
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	// flag stops at the first positional argument, leaving any later flags unread.
	if flags.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "Unexpected positional arguments. Pass the command as one quoted -script value.")
		return 2
	}
	if status := o.validate(); status != 0 {
		return status
	}
	closeLog, err := o.configureLogging()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error opening log file: %v\n", err)
		return 1
	}
	defer func() {
		if err := closeLog(); err != nil && status == 0 {
			fmt.Fprintln(os.Stderr, "Could not close the log file")
			status = 1
		}
	}()
	if status := o.validateTarget(); status != 0 {
		return status
	}
	state, stateStatus := o.loadSession()
	if stateStatus != 0 {
		return stateStatus
	}

	processCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return o.runWithCredentials(processCtx, state)
}

func (o *options) runWithCredentials(processCtx context.Context, state *client.SessionState) (status int) {
	var pass string
	cacheCtx, cacheCancel := context.WithTimeout(processCtx, o.timeout)
	detectedCache, cleanupCache, err := resolveCredentialCache(cacheCtx, o.ccache, o.useKerberos, o.useNTLM || o.useHvSocket || onWindows)
	cacheCancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Could not prepare the Kerberos credential cache")
		return 1
	}
	defer func() {
		if err := cleanupCache(); err != nil {
			fmt.Fprintln(os.Stderr, "Could not remove the temporary Kerberos credential cache")
			status = 1
		}
	}()

	if o.username != "" && detectedCache == "" {
		pass = getPassword(processCtx, o.password)
		if processCtx.Err() != nil {
			return 1
		}
	}

	needCreds := o.username != "" || (o.restoreSession != "" && !auth.SupportsSSO())
	if needCreds && pass == "" && detectedCache == "" {
		fmt.Fprintln(os.Stderr, "Error: password is required (use -pass, PSRP_PASSWORD env, or stdin)")
		return 1
	}

	return o.runSession(processCtx, state, o.clientConfig(pass, detectedCache))
}

func (o *options) configureSession(psrp *client.Client) error {
	if o.logLevel != "" {
		psrp.SetSlogLogger(slog.Default())
	}

	if o.sessionID != "" {
		psrp.SetSessionID(o.sessionID)
	}
	if o.poolID != "" {
		return psrp.SetPoolID(o.poolID)
	}

	return nil
}

func (o *options) runSession(processCtx context.Context, state *client.SessionState, cfg client.Config) (status int) {
	psrp, err := client.New(o.server, cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating client: %v\n", err)
		return 1
	}

	var restored *client.SessionState
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(processCtx), 5*time.Second)
		defer cancel()
		strategy := client.CloseStrategyGraceful
		if restored != nil {
			var err error
			strategy, err = finishRestoredSession(cleanup, psrp, len(restored.PipelineIDs), o.recoverCommandID != "",
				o.doDisconnect, o.restoreSession, o.saveSession)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				status = 1
			}
		}
		if err := psrp.CloseWithStrategy(cleanup, strategy); err != nil {
			fmt.Fprintln(os.Stderr, "Could not close the remote session")
			status = 1
		}
	}()

	if err := o.configureSession(psrp); err != nil {
		fmt.Fprintf(os.Stderr, "Invalid PoolID: %v\n", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(processCtx, o.timeout)
	defer cancel()

	fmt.Printf("Connecting to %s...\n", psrp.Endpoint())

	if o.listSessions {
		return o.listDisconnectedSessions(ctx, psrp)
	}
	if status := o.connect(ctx, psrp, state); status != 0 {
		return status
	}
	restored = state

	status = o.executeOperation(ctx, processCtx, psrp)
	if status == 0 && o.doDisconnect && restored == nil && !o.asyncExec {
		cleanup, stop := context.WithTimeout(context.WithoutCancel(processCtx), 5*time.Second)
		defer stop()
		return o.disconnectSession(cleanup, psrp)
	}
	return status
}

func (o *options) connect(ctx context.Context, psrp *client.Client, state *client.SessionState) int {
	switch {
	case o.reconnectShellID != "":
		fmt.Printf("Reconnecting to shell %s...\n", o.reconnectShellID)
		if err := psrp.Reconnect(ctx, o.reconnectShellID); err != nil {
			fmt.Fprintln(os.Stderr, "Could not reconnect to the shell")
			return 1
		}
	case state != nil:
		if err := psrp.ReconnectSession(ctx, state); err != nil {
			fmt.Fprintf(os.Stderr, "Error restoring session: %v\n", err)
			return 1
		}
		if len(state.PipelineIDs) != 0 {
			fmt.Println("Restored pipelines:")
			for _, id := range state.PipelineIDs {
				fmt.Printf(" - %s\n", id)
			}
		}
	case o.useCmd:
		if err := psrp.ConnectWSManOnly(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "Error connecting (WinRS): %v\n", err)
			return 1
		}
	default:
		if err := psrp.Connect(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "Error connecting: %v\n", err)
			return 1
		}
	}

	fmt.Println("Connected!")
	if !o.useCmd {
		fmt.Printf("State: %s\n", psrp.State())
		fmt.Printf("Health: %s\n", psrp.Health())
	}
	return 0
}

func newProgressPrinter(w io.Writer) func(int64, int64) {
	var lastPrint time.Time
	var lastPercent float64 = -1
	return func(transferred, total int64) {
		if total <= 0 {
			return
		}
		percent := (float64(transferred) / float64(total)) * 100
		if transferred < total && percent-lastPercent < 0.5 && time.Since(lastPrint) < 500*time.Millisecond {
			return
		}
		lastPercent = percent
		lastPrint = time.Now()
		_, _ = fmt.Fprintf(w, "\rProgress: %5.1f%% (%s/%s)          ", percent, formatBytes(transferred), formatBytes(total))
		if transferred >= total {
			_, _ = fmt.Fprintln(w)
		}
	}
}

// getPassword returns a password from the flag, environment, or stdin.
func getPassword(ctx context.Context, flagValue string) string {
	if flagValue != "" {
		return flagValue
	}

	if envPass := os.Getenv("PSRP_PASSWORD"); envPass != "" {
		return envPass
	}

	input := os.Stdin
	fd := int(input.Fd())
	var read func() (string, error)
	if term.IsTerminal(fd) {
		// Raw mode lets the line editor handle Ctrl+C and Ctrl+D.
		previous, err := term.MakeRaw(fd)
		if err != nil {
			return ""
		}
		defer func() { _ = term.Restore(fd, previous) }()
		terminal := term.NewTerminal(struct {
			io.Reader
			io.Writer
		}{input, os.Stderr}, "")
		read = func() (string, error) { return terminal.ReadPassword("Password: ") }
	} else {
		fmt.Fprint(os.Stderr, "Password: ")
		read = func() (string, error) {
			line, err := bufio.NewReader(input).ReadString('\n')
			if errors.Is(err, io.EOF) {
				err = nil
			}
			if content, ok := strings.CutSuffix(line, "\n"); ok {
				line = strings.TrimSuffix(content, "\r")
			}
			return line, err
		}
	}

	// A signal sent to the process must let run unwind even when stdin blocks.
	result := make(chan string, 1)
	go func() {
		password, err := read()
		if err != nil {
			password = ""
		}
		result <- password
	}()
	select {
	case password := <-result:
		return password
	case <-ctx.Done():
		return ""
	}
}

const nilDisplay = "<nil>"

// formatObject converts a deserialized CLIXML object to a human-readable string.
func formatObject(v interface{}) string {
	return formatValue(v, make(map[*serialization.PSObject]bool))
}

func formatValue(v any, active map[*serialization.PSObject]bool) string {
	if v == nil {
		return nilDisplay
	}
	switch val := v.(type) {
	case string:
		return val
	case *serialization.PSObject:
		return formatPSObject(val, active)
	case []interface{}:
		// Format slices recursively
		var items []string
		for _, item := range val {
			items = append(items, formatValue(item, active))
		}
		return "[" + strings.Join(items, ", ") + "]"
	case bool:
		return fmt.Sprintf("%t", val)
	case int32, int64, float64:
		return fmt.Sprintf("%v", val)
	default:
		return fmt.Sprintf("%v", v)
	}
}

// Extended members take precedence, matching PSObject.Get. Restrict cycle
// detection to the current path so siblings sharing one object remain visible.
func formatPSObject(val *serialization.PSObject, active map[*serialization.PSObject]bool) string {
	if val == nil {
		return nilDisplay
	}
	if val.ToString != "" {
		return val.ToString
	}
	if active[val] {
		return "<reference>"
	}
	active[val] = true
	defer delete(active, val)
	if val.Value != nil {
		return formatValue(val.Value, active)
	}
	parts := make([]string, 0, len(val.Properties)+len(val.Members))
	for k, prop := range val.Properties {
		if _, overridden := val.Members[k]; !overridden {
			parts = append(parts, k+"="+formatValue(prop, active))
		}
	}
	for k, prop := range val.Members {
		parts = append(parts, k+"="+formatValue(prop, active))
	}
	slices.Sort(parts)
	return strings.Join(parts, " ")
}
