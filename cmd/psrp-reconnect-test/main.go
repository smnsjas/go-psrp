// Package main provides a test tool for PSRP session disconnect/reconnect.
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/smnsjas/go-psrp/client"
	"golang.org/x/term"
)

func main() {
	os.Exit(run())
}

func run() (status int) {
	server := flag.String("server", "", "Remote server hostname")
	username := flag.String("user", "", "Username (user@domain)")
	password := flag.String("pass", "", "Password (optional, will prompt if missing)")
	useTLS := flag.Bool("tls", true, "Use HTTPS")
	insecure := flag.Bool("insecure", false, "Skip TLS verification")
	ntlm := flag.Bool("ntlm", false, "Use NTLM authentication")
	domain := flag.String("domain", "", "Domain for NTLM authentication")

	flag.Parse()

	if *server == "" || *username == "" {
		fmt.Fprintln(os.Stderr, "Usage: psrp-reconnect-test -server <host> -user <user> [options]")
		flag.PrintDefaults()
		return 2
	}

	pass, err := getPassword(*password)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Read password: %v\n", err)
		return 1
	}

	cfg := client.DefaultConfig()
	cfg.Username = *username
	cfg.Password = pass
	cfg.Domain = *domain
	cfg.UseTLS = *useTLS
	cfg.InsecureSkipVerify = *insecure
	if *ntlm {
		cfg.AuthType = client.AuthNTLM
	}

	fmt.Printf("Creating client to %s...\n", *server)
	c, err := client.New(*server, cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Create client: %v\n", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		fmt.Println("Closing session...")
		if err := c.Close(cleanup); err != nil {
			fmt.Fprintf(os.Stderr, "Close: %v\n", err)
			status = 1
		}
		if status == 0 {
			fmt.Println("Done.")
		}
	}()

	fmt.Println("1. Connecting...")
	connect, cancel := context.WithTimeout(ctx, cfg.Timeout)
	err = c.Connect(connect)
	cancel()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Connect: %v\n", err)
		return 1
	}
	fmt.Printf("   Connected! ShellID: %s\n", c.ShellID())

	return runReconnectCycle(ctx, c, cfg.Timeout)
}

func runReconnectCycle(ctx context.Context, c *client.Client, timeout time.Duration) int {
	// 2. Execute Command
	fmt.Println("2. Executing 'Get-Date'...")
	if err := executeDate(ctx, c); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}

	// Save ShellID
	shellID := c.ShellID()

	// 3. Disconnect
	fmt.Println("3. Disconnecting...")
	if err := c.Disconnect(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "Disconnect: %v\n", err)
		return 1
	}
	if c.IsConnected() {
		fmt.Fprintln(os.Stderr, "Client reported connected after disconnect")
		return 1
	}
	fmt.Println("   Disconnected successfully.")

	// 4. Wait
	fmt.Println("4. Waiting 2 seconds...")
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		fmt.Fprintln(os.Stderr, ctx.Err())
		return 1
	case <-timer.C:
	}

	// 5. Reconnect
	fmt.Printf("5. Reconnecting to ShellID: %s...\n", shellID)
	reconnect, cancel := context.WithTimeout(ctx, timeout)
	err := c.Reconnect(reconnect, shellID)
	cancel()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Reconnect: %v\n", err)
		return 1
	}
	fmt.Println("   Reconnected!")

	// 6. Execute Command again
	fmt.Println("6. Executing 'Get-Date' again...")
	if err := executeDate(ctx, c); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func executeDate(ctx context.Context, c *client.Client) error {
	res, err := c.Execute(ctx, "Get-Date")
	if err != nil {
		return fmt.Errorf("execute Get-Date: %w", err)
	}
	if res == nil || res.HadErrors || len(res.Output) == 0 {
		return fmt.Errorf("Get-Date failed or returned no output")
	}
	fmt.Printf("   Output: %v\n", strings.TrimSpace(fmt.Sprint(res.Output...)))
	return nil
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
