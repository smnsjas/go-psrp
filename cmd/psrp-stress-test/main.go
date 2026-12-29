// Package main provides a stress test tool for PSRP client concurrency.
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/smnsjas/go-psrp/client"
	"golang.org/x/term"
)

const (
	transportWSMan    = "wsman"
	transportHvSocket = "hvsocket"
)

func main() {
	os.Exit(run())
}

func run() (status int) {
	server := flag.String("server", "", "WinRM server hostname")
	username := flag.String("user", "", "Username")
	domain := flag.String("domain", "", "Domain for NTLM authentication")
	password := flag.String("pass", "", "Password")
	useTLS := flag.Bool("tls", true, "Use HTTPS")
	insecure := flag.Bool("insecure", false, "Skip TLS verify")
	useNTLM := flag.Bool("ntlm", false, "Use NTLM authentication")
	useKerberos := flag.Bool("kerberos", false, "Use Kerberos authentication")

	// Transport configuration
	transport := flag.String("transport", transportWSMan, "Transport type (wsman or hvsocket)")
	vmid := flag.String("vmid", "", "Hyper-V VM GUID (required for hvsocket)")

	concurrent := flag.Int("concurrent", 5, "Number of concurrent requests to spawn")
	maxRunspaces := flag.Int("max-runspaces", 2, "Client MaxRunspaces limit (semaphore size)")
	maxQueue := flag.Int("max-queue", 100, "Client MaxQueueSize limit")
	sleepSec := flag.Int("sleep", 2, "Seconds to sleep in each request")
	enableCBT := flag.Bool("cbt", false, "Enable Channel Binding Tokens (CBT) for NTLM (Extended Protection)")
	logLevel := flag.String("loglevel", "", "Log level: debug, info, warn, error")

	flag.Parse()

	if !validTarget(*transport, *server, *vmid, *username) {
		return 2
	}
	if *concurrent <= 0 || *maxRunspaces <= 0 || *sleepSec < 0 || (*useKerberos && *useNTLM) {
		fmt.Fprintln(os.Stderr, "Invalid stress test settings")
		return 2
	}
	level, ok := parseLogLevel(*logLevel)
	if !ok {
		fmt.Fprintf(os.Stderr, "Invalid log level '%s'\n", *logLevel)
		return 2
	}
	pass, err := getPassword(*password)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Read password: %v\n", err)
		return 1
	}

	cfg := client.DefaultConfig()
	cfg.Username = *username
	cfg.Domain = *domain
	cfg.Password = pass
	cfg.UseTLS = *useTLS
	cfg.InsecureSkipVerify = *insecure
	cfg.MaxRunspaces = *maxRunspaces
	cfg.MaxQueueSize = *maxQueue
	cfg.EnableCBT = *enableCBT
	if *useKerberos {
		cfg.AuthType = client.AuthKerberos
	} else if *useNTLM {
		cfg.AuthType = client.AuthNTLM
	}

	target := *server
	if *transport == transportHvSocket {
		cfg.Transport = client.TransportHvSocket
		cfg.VMID = *vmid
		target = *vmid // client.New expects target to be VMID for HvSocket (or hostname for WSMan)
		fmt.Printf("Creating HvSocket client to VM %s (MaxRunspaces=%d)...\n", *vmid, *maxRunspaces)
	} else {
		fmt.Printf("Creating WSMan client to %s (Auth: %v, MaxRunspaces=%d)...\n", *server, cfg.AuthType, *maxRunspaces)
	}

	c, err := client.New(target, cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Create client: %v\n", err)
		return 1
	}
	if *logLevel != "" {
		c.SetSlogLogger(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	defer closeClient(ctx, c, &status)

	fmt.Println("Connecting...")
	connect, cancel := context.WithTimeout(ctx, cfg.Timeout)
	err = c.Connect(connect)
	cancel()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Connect: %v\n", err)
		return 1
	}

	return runRequests(ctx, c, *concurrent, *sleepSec, *maxRunspaces)
}

func validTarget(transport, server, vmid, username string) bool {
	switch transport {
	case transportWSMan:
		if server == "" || username == "" {
			fmt.Fprintln(os.Stderr, "Usage: psrp-stress-test -transport wsman -server <host> -user <user> [options]")
			flag.PrintDefaults()
			return false
		}
	case transportHvSocket:
		if vmid == "" || username == "" {
			fmt.Fprintln(os.Stderr, "Usage: psrp-stress-test -transport hvsocket -vmid <guid> -user <user> [options]")
			flag.PrintDefaults()
			return false
		}
	default:
		fmt.Fprintf(os.Stderr, "Unknown transport: %s\n", transport)
		return false
	}

	return true
}

func parseLogLevel(level string) (slog.Level, bool) {
	switch strings.ToLower(level) {
	case "debug":
		return slog.LevelDebug, true
	case "", "info":
		return slog.LevelInfo, true
	case "warn":
		return slog.LevelWarn, true
	case "error":
		return slog.LevelError, true
	default:
		return 0, false
	}
}

func closeClient(ctx context.Context, c *client.Client, status *int) {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := c.Close(cleanup); err != nil {
		fmt.Fprintln(os.Stderr, "Could not close the remote session")
		*status = 1
	}
}

func runRequests(ctx context.Context, c *client.Client, concurrent, sleepSec, maxRunspaces int) int {
	fmt.Printf("Spawning %d concurrent requests (each sleeps %ds)...\n", concurrent, sleepSec)
	fmt.Println("Observe: Only", maxRunspaces, "should run at once.")
	fmt.Println("---------------------------------------------------")

	var wg sync.WaitGroup
	var failures atomic.Int64
	start := time.Now()

	for i := range concurrent {
		id := i + 1
		wg.Go(func() {

			// Script calls Start-Sleep
			script := fmt.Sprintf("Write-Output 'Start %d'; Start-Sleep -Seconds %d; Write-Output 'End %d'", id, sleepSec, id)

			reqStart := time.Now()
			res, err := c.Execute(ctx, script)

			duration := time.Since(reqStart)
			if err != nil || res == nil || res.HadErrors || len(res.Output) != 2 || res.Output[0] != fmt.Sprintf("Start %d", id) || res.Output[1] != fmt.Sprintf("End %d", id) {
				failures.Add(1)
				fmt.Fprintf(os.Stderr, "[%s] Req %d failed.\n", time.Since(start).Round(time.Millisecond), id)
				return
			}

			fmt.Printf("[%s] Req %d: Finished in %s. Output: %v\n",
				time.Since(start).Round(time.Millisecond), id, duration.Round(time.Millisecond), res.Output)
		})
	}

	wg.Wait()
	fmt.Println("---------------------------------------------------")
	if count := failures.Load(); count > 0 {
		fmt.Fprintf(os.Stderr, "%d of %d requests failed.\n", count, concurrent)
		return 1
	}
	fmt.Printf("All %d requests completed successfully.\n", concurrent)
	return 0
}

// getPassword returns password from flag, env var, or prompts for it.
func getPassword(flagValue string) (string, error) {
	// 1. Check flag
	if flagValue != "" {
		return flagValue, nil
	}

	// 2. Check environment variable
	if envPass := os.Getenv("PSRP_PASSWORD"); envPass != "" {
		return envPass, nil
	}

	// 3. Prompt for password (hide input if terminal)
	fmt.Fprint(os.Stderr, "Password: ")

	// Use os.Stdin.Fd() cast to int for cross-platform compatibility
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		// Terminal: read password without echo
		passBytes, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr) // newline after password
		return string(passBytes), err
	}

	// Not a terminal (piped input): read line
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && (err != io.EOF || line == "") {
		return "", err
	}
	return strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r"), nil
}
