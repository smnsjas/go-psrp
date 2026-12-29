// psrp-demo demonstrates concurrent PowerShell command execution.
//
// Usage:
//
//	psrp-demo -server hostname -user username [-tls] [-ntlm] [-insecure]
//
// The demo runs multiple commands concurrently to demonstrate multiplexing.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/smnsjas/go-psrp/client"
	"golang.org/x/term"
)

func main() {
	os.Exit(run())
}

func run() int {
	// Parse flags
	server := flag.String("server", "", "Target server hostname")
	user := flag.String("user", "", "Username for authentication")
	domain := flag.String("domain", "", "Domain for NTLM authentication")
	useTLS := flag.Bool("tls", true, "Use HTTPS (port 5986)")
	useNTLM := flag.Bool("ntlm", false, "Use NTLM authentication")
	insecure := flag.Bool("insecure", false, "Skip TLS certificate verification")
	concurrent := flag.Int("concurrent", 3, "Number of concurrent commands to run")

	// HvSocket (PowerShell Direct) flags
	useHvSocket := flag.Bool("hvsocket", false, "Use Hyper-V Socket (PowerShell Direct) transport")
	vmID := flag.String("vmid", "", "VM GUID for HvSocket connection")
	configName := flag.String("configname", "", "PowerShell configuration name (optional, for HvSocket)")

	flag.Parse()

	if !validDemoTarget(*server, *user, *useHvSocket, *vmID, *concurrent) {
		return 2
	}

	password := os.Getenv("PSRP_PASSWORD")
	if password == "" {
		fmt.Fprint(os.Stderr, "Password: ")
		passwordBytes, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading password: %v\n", err)
			return 1
		}
		password = string(passwordBytes)
	}

	// Build config
	cfg := client.DefaultConfig()
	cfg.Username = *user
	cfg.Password = password
	cfg.Domain = *domain
	cfg.UseTLS = *useTLS
	cfg.InsecureSkipVerify = *insecure
	cfg.MaxRunspaces = *concurrent

	if *useNTLM {
		cfg.AuthType = client.AuthNTLM
	}

	// HvSocket transport configuration
	if *useHvSocket {
		cfg.Transport = client.TransportHvSocket
		cfg.VMID = *vmID
		cfg.ConfigurationName = *configName
	}

	return runDemo(*server, cfg)
}

func validDemoTarget(server, user string, useHvSocket bool, vmID string, concurrent int) bool {
	if (server == "" && !useHvSocket) || user == "" {
		fmt.Fprintln(os.Stderr, "Usage: psrp-demo -server hostname -user username [-tls] [-ntlm] [-insecure] [-concurrent N]")
		fmt.Fprintln(os.Stderr, "   OR: psrp-demo -hvsocket -vmid <VMID> -user username [-configname name] [-concurrent N]")
		return false
	}

	if useHvSocket && vmID == "" {
		fmt.Fprintln(os.Stderr, "Error: -vmid is required when using -hvsocket")
		return false
	}
	if concurrent <= 0 {
		fmt.Fprintln(os.Stderr, "Error: -concurrent must be positive")
		return false
	}
	return true
}

func runDemo(server string, cfg client.Config) (status int) {
	// Create client
	c, err := client.New(server, cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating client: %v\n", err)
		return 1
	}

	// Connect
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := c.Close(cleanup); err != nil {
			fmt.Fprintf(os.Stderr, "Error closing session: %v\n", err)
			status = 1
		}
	}()
	target := c.Endpoint()
	if cfg.Transport == client.TransportHvSocket {
		target = cfg.VMID
	}
	fmt.Printf("Connecting to %s...\n", target)

	connect, cancel := context.WithTimeout(ctx, cfg.Timeout)
	err = c.Connect(connect)
	cancel()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error connecting: %v\n", err)
		return 1
	}

	fmt.Println("Connected!")
	if err := runCommands(ctx, c, cfg.MaxRunspaces); err != nil {
		fmt.Fprintf(os.Stderr, "%v.\n", err)
		return 1
	}
	return 0
}

func runCommands(ctx context.Context, c *client.Client, concurrent int) error {
	fmt.Printf("\n=== Concurrent Execution Demo (max %d concurrent) ===\n\n", concurrent)
	// Define test commands
	commands := []struct {
		name   string
		script string
	}{
		{"Get hostname", "$env:COMPUTERNAME"},
		{"Get user", "$env:USERNAME"},
		{"Get date", "Get-Date -Format 'yyyy-MM-dd HH:mm:ss'"},
		{"Get PS version", "$PSVersionTable.PSVersion.ToString()"},
		{"Simple math", "1 + 1"},
	}

	// Run commands concurrently
	var wg sync.WaitGroup
	var failures atomic.Int64
	start := time.Now()

	for i, cmd := range commands {
		wg.Go(func() {

			cmdStart := time.Now()
			fmt.Printf("[%d] Starting: %s\n", i+1, cmd.name)

			result, err := c.Execute(ctx, cmd.script)
			elapsed := time.Since(cmdStart)

			if err != nil {
				failures.Add(1)
				fmt.Fprintf(os.Stderr, "[%d] ERROR: %s - %v (%.2fs)\n", i+1, cmd.name, err, elapsed.Seconds())
				return
			}
			if result == nil || result.HadErrors {
				failures.Add(1)
				fmt.Fprintf(os.Stderr, "[%d] ERROR: %s reported a PowerShell error (%.2fs)\n", i+1, cmd.name, elapsed.Seconds())
				return
			}

			// Get first output value
			output := "<no output>"
			if len(result.Output) > 0 {
				output = fmt.Sprintf("%v", result.Output[0])
			}

			fmt.Printf("[%d] Done: %s = %s (%.2fs)\n", i+1, cmd.name, output, elapsed.Seconds())
		})
	}

	wg.Wait()
	if count := failures.Load(); count > 0 {
		return fmt.Errorf("%d of %d commands failed", count, len(commands))
	}
	totalElapsed := time.Since(start)

	fmt.Printf("\n=== All %d commands completed in %.2fs ===\n", len(commands), totalElapsed.Seconds())

	// If running sequentially, it would take ~5x longer
	// With multiplexing, commands overlap
	fmt.Println("\nMultiplexing allows commands to run in parallel on a single connection!")
	return nil
}
