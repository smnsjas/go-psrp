# go-psrp

<!-- markdownlint-disable MD013 -->
[![Go Reference](https://pkg.go.dev/badge/github.com/smnsjas/go-psrp.svg)](https://pkg.go.dev/github.com/smnsjas/go-psrp)
[![Go Report Card](https://goreportcard.com/badge/github.com/smnsjas/go-psrp)](https://goreportcard.com/report/github.com/smnsjas/go-psrp)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
<!-- markdownlint-enable MD013 -->

PowerShell Remoting Protocol client for Go with multiple transport layers.

See the [protocol compliance matrix](docs/protocol.md) for specification sections, regression tests and known limits.

## Build and run

Use **Go 1.27.5** from the root of this `go-psrp` checkout. The first build
downloads the dependencies in [go.mod](go.mod), including `go-psrpcore`.
You can build the CLI and view its help without PowerShell, a second checkout
or a remote server.

### macOS and Linux

```sh
go version
go build -o ./psrp-client ./cmd/psrp-client
./psrp-client -h
```

### Windows PowerShell

```powershell
go version
go build -o .\psrp-client.exe ./cmd/psrp-client
.\psrp-client.exe -h
```

Both print `Usage of psrp-client:` and the available flags. For a one-off
run, use `go run ./cmd/psrp-client -h`. Build the whole package so Go
includes the files that define the flags, credentials and operations.

### Run a remote command

Use a host you administer with a [WinRM HTTPS listener](#winrm-server-setup)
and a trusted certificate for its hostname. Replace the example host and
account below. The default port is 5986.

On macOS or Linux, this example requests NTLM over HTTPS. Enter the password
at the prompt. For automation, supply `PSRP_PASSWORD` from a secret store.

```sh
./psrp-client -server server.example.com -user 'EXAMPLE\alice' -ntlm -script 'Get-Date'
```

On Windows, omit `-user` to use your signed-in account through SSPI.

```powershell
.\psrp-client.exe -server server.example.com -script 'Get-Date'
```

The command runs on the server. For a local PowerShell smoke test without
WinRM, see the [go-psrpcore example](https://github.com/smnsjas/go-psrpcore/tree/5a1ad12f53a1e3cf83968f5b7ab3a7a7dc8123a0/cmd/psrp-client).
For Kerberos, Hyper-V and other options see [CLI tool](#cli-tool).

### Cross-compile from macOS or Linux

```sh
GOOS=darwin GOARCH=arm64 go build -o ./psrp-client-darwin-arm64 ./cmd/psrp-client
GOOS=linux GOARCH=amd64 go build -o ./psrp-client-linux-amd64 ./cmd/psrp-client
GOOS=windows GOARCH=amd64 go build -o ./psrp-client.exe ./cmd/psrp-client
```

Run the resulting binary on the matching operating system and architecture.

### Other commands

Use `go build ./...` to compile all packages without saving executables.
These commands show each diagnostic tool's options without opening a
connection. Use a dedicated test host for the reconnect and load tests.

| Purpose | Command |
| ------- | ------- |
| Concurrent PowerShell commands | `go run ./cmd/psrp-demo -h` |
| Session disconnect and reconnect | `go run ./cmd/psrp-reconnect-test -h` |
| Load and queue limits | `go run ./cmd/psrp-stress-test -h` |

## Overview

This library builds on [go-psrpcore](https://github.com/smnsjas/go-psrpcore) by
adding transport layers, making it ready for production PowerShell remoting.

<!-- markdownlint-disable MD013 -->
```text
┌─────────────────────────────────────────────────────────┐
│                    Your Application                     │
└─────────────────────────────────────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────────┐
│                       go-psrp                           │
│  ┌─────────────────────────────────────────────────┐    │
│  │  client/       High-level convenience API       │    │
│  └─────────────────────────────────────────────────┘    │
│  ┌─────────────────────────────────────────────────┐    │
│  │  powershell/   RunspacePool + Pipeline mgmt     │    │
│  └─────────────────────────────────────────────────┘    │
│  ┌─────────────────────────────────────────────────┐    │
│  │  wsman/        WSMan/WinRM transport            │    │
│  └─────────────────────────────────────────────────┘    │
│  ┌─────────────────────────────────────────────────┐    │
│  │  hvsock/      Hyper-V Socket (PowerShell Direct)│    │
│  └─────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────────┐
│                     go-psrpcore                         │
│              (Sans-IO PSRP protocol)                    │
└─────────────────────────────────────────────────────────┘
```
<!-- markdownlint-enable MD013 -->

## Features

- **Multiple Transports**
  - **WSMan/WinRM** - HTTP/HTTPS with SOAP (standard remote PowerShell)
  - **HVSocket** - PowerShell Direct to Hyper-V VMs (Windows only)
- **Authentication**
  - Basic and Digest default to verified HTTPS. NTLM requires verified HTTPS and supports channel binding.
  - Certificate authentication uses mutual TLS. See [WinRM client policy](docs/SECURITY_GUIDE.md#winrm-client-policy).
  - Kerberos uses Windows SSPI or the cross-platform Go Kerberos library.
  - Kerberos protects SOAP messages on HTTP. Unencrypted HTTP is disabled by default.
- **Full PSRP Support** - RunspacePools, Pipelines, Output streams
- **Resilient** - Built-in keepalive support (transport-aware) and
  configurable idle timeouts
- **High-Level API** - Simple command execution
- **Secure** - TLS 1.2+ by default, pure Go implementation

## Use the Go client library

The published `v0.2.0` release pins a core revision that Go can no longer
fetch. To try the current API, create a new directory called `psrp-example`
beside this `go-psrp` checkout. Save the following program as `main.go`
in that directory. It uses the same verified HTTPS and NTLM connection as
the first CLI example.

```go
package main

import (
    "context"
    "fmt"
    "log"
    "os"
    "time"

    "github.com/smnsjas/go-psrp/client"
)

func main() {
    if err := run(); err != nil {
        log.Fatal(err)
    }
}

func run() error {
    cfg := client.DefaultConfig()
    cfg.AuthType = client.AuthNTLM
    cfg.Username = os.Getenv("PSRP_USERNAME")
    cfg.Password = os.Getenv("PSRP_PASSWORD")
    c, err := client.New(os.Getenv("PSRP_SERVER"), cfg)
    if err != nil {
        return err
    }
    defer c.Close(context.Background())

    ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
    defer cancel()
    if err := c.Connect(ctx); err != nil {
        return err
    }
    result, err := c.Execute(ctx, "Get-Date")
    if err != nil {
        return err
    }
    if result.HadErrors {
        return fmt.Errorf("Get-Date returned %d PowerShell errors", len(result.Errors))
    }
    for _, obj := range result.Output {
        fmt.Printf("%+v\n", obj)
    }
    return nil
}
```

Run these commands **inside `psrp-example`**. The local replacement belongs
to the example module only. Adjust the relative path if your checkout has a
different directory name.

```sh
go mod init example.com/psrp-example
go mod edit -replace=github.com/smnsjas/go-psrp=../go-psrp
go mod tidy
go build .
```

To run it, set `PSRP_SERVER`, `PSRP_USERNAME` and `PSRP_PASSWORD` in the
example process's environment, then run `go run .`. The first two variables
are specific to this sample. The CLI uses `-server` and `-user`.

The remaining Go snippets show individual operations or configuration
options. They assume the surrounding `run` function above. Add the standard
library imports each snippet uses, such as `sync` for concurrent execution.
Apply configuration changes before `client.New`. For operations, use a
connected client `c` and a live context `ctx`.

### Concurrent Execution

Set `cfg.MaxRunspaces = 5` before calling `client.New`. After connecting,
use `sync.WaitGroup` to keep the client open until both commands finish.

```go
var wg sync.WaitGroup
for _, script := range []string{"Get-Date", "Get-Process"} {
    wg.Go(func() {
        result, err := c.Execute(ctx, script)
        if err != nil {
            log.Printf("%s failed: %v", script, err)
            return
        }
        log.Printf("%s returned %d objects and %d errors",
            script, len(result.Output), len(result.Errors))
    })
}
wg.Wait()
```

### Streaming Output

This short command emits ten output records. Call `Wait` to check the
pipeline's final status. For commands that also write errors, warnings or
other streams, drain those channels concurrently so their buffers cannot fill.

```go
script := "1..10 | ForEach-Object { $_; Start-Sleep 1 }"
stream, err := c.ExecuteStream(ctx, script)
if err != nil {
    return err
}
for msg := range stream.Output {
    fmt.Println(string(msg.Data)) // Raw CLIXML
}
return stream.Wait()
```

### WS-Management Eventing (WMI Events)

Subscribe to process creation events over WSMan. This example stops at
the first polling error or when the subscription closes.

```go
sub, err := c.Subscribe(ctx, "SELECT * FROM Win32_ProcessStartTrace")
if err != nil {
    return err
}
defer sub.Close()

for {
    select {
    case event, ok := <-sub.Events:
        if !ok {
            return nil
        }
        fmt.Printf("Event: %s\n", event)
    case err, ok := <-sub.Errors:
        if !ok {
            return nil
        }
        return err
    }
}
```

### Resilience & Reconnection

The [Go client](client/doc.go) leaves automatic reconnection, command retries
and circuit breaking disabled by default. The `psrp-client` CLI enables its
circuit breaker at five failures. Use `-breaker-threshold 0` to disable it.
Only enable command retries for scripts that are safe to run more than once.

#### Manual Reconnection (WSMan only)

Disconnect from a session and reconnect later:

```go
// Save the original pool, message counter and outstanding command IDs.
if err := c.SaveState(path); err != nil {
    return err
}
if err := c.Disconnect(ctx); err != nil {
    return err
}

// Later, use the same endpoint and PowerShell configuration.
state, err := client.LoadState(path)
if err != nil {
    return err
}
c2, err := client.New(target, cfg)
if err != nil {
    return err
}
defer c2.Close(context.Background())
if err := c2.ReconnectSession(ctx, state); err != nil {
    return err
}
```

#### Automatic Reconnection

Enable automatic reconnection for transient failures (network issues, VM
pause/resume, etc.):

```go
cfg := client.DefaultConfig()
// ... auth settings ...

// Enable auto-reconnect
cfg.Reconnect.Enabled = true

// Optional reconnect settings
cfg.Reconnect.MaxAttempts = 5                 // Attempts per failed session (0 = unlimited)
cfg.Reconnect.InitialDelay = 1 * time.Second  // Delay after the first failed attempt
cfg.Reconnect.MaxDelay = 30 * time.Second     // Max delay cap (exponential backoff)
cfg.Reconnect.Jitter = 0.2                    // Randomness factor (0.0-1.0)
```

Set the policy before calling `client.New`. The first attempt starts when
the monitor detects an unhealthy session. Each attempt uses `cfg.Timeout`
and the runspace opening deadline. The delay between attempts, including
jitter, is capped at `MaxDelay`. After the limit is reached, call `Connect`
or `Reconnect` explicitly. A successful connection resets the budget.

WSMan can reattach to a shell that the server still holds. PowerShell
Direct opens a fresh pool, so previous variables and running pipelines
are unavailable there. Automatic reconnection never resubmits commands.

#### Command Retry (Transient Errors)

Only enable retries on a client dedicated to idempotent commands. A lost
response can mean the server already ran the script. Configure the policy
before passing `cfg` to `client.New`.

```go
// Enable command retry
cfg.Retry = client.DefaultRetryPolicy()
cfg.Retry.MaxAttempts = 3
cfg.Retry.InitialDelay = 100 * time.Millisecond
cfg.Retry.MaxDelay = 5 * time.Second
```

`MaxAttempts` includes the original execution. `MaxDelay` includes jitter.
If a retry is blocked, check `errors.Is(err, client.ErrOutcomeUnknown)`
before deciding whether to try again.

#### Circuit Breaker (Fail Fast)

Prevent resource exhaustion when the server is down by failing fast:

```go
// Enable circuit breaker
cfg.CircuitBreaker = client.DefaultCircuitBreakerPolicy()
cfg.CircuitBreaker.FailureThreshold = 5      // Open after 5 consecutive failures
cfg.CircuitBreaker.ResetTimeout = 30 * time.Second // Wait 30s before probing
```

After the reset timeout, one command at a time can probe the connection.
Concurrent calls return `client.ErrCircuitOpen` while a probe is running.

### PowerShell Direct (HVSocket) - Windows Only

Connect directly to a Hyper-V VM without network configuration:

```go
cfg := client.DefaultConfig()
cfg.Transport = client.TransportHvSocket
cfg.VMID = "12345678-1234-1234-1234-123456789abc" // VM GUID
cfg.Username = "administrator"
cfg.Password = os.Getenv("PSRP_PASSWORD")
cfg.Domain = "."  // "." for local accounts

c, err := client.New("", cfg) // No server hostname is needed.
if err != nil {
    return err
}
defer c.Close(context.Background())
if err := c.Connect(ctx); err != nil {
    return err
}
```

### Using NTLM Authentication

When using the low-level Basic, Digest, certificate or NTLM handlers, pass a standard
`*http.Transport` configured with certificate verification and the standard
TLS dialer. Custom round trippers cannot establish these guarantees.

Direct NTLM requires verified HTTPS. Keep certificate
validation enabled.

```go
cfg := client.DefaultConfig()
cfg.Username = "DOMAIN\\user"  // Note: DOMAIN\user format
cfg.Password = os.Getenv("PSRP_PASSWORD")
cfg.AuthType = client.AuthNTLM
cfg.UseTLS = true
cfg.Port = 5986
cfg.EnableCBT = true // Enable Extended Protection (requires HTTPS)
```

### WinRM authentication policy

Set `cfg.WSManConfig` to apply the same local policy to commands, the pool
receiver and transfer workers. Use `wsman.DefaultClientConfig()` for defaults.
The [security guide](docs/SECURITY_GUIDE.md#winrm-client-policy) covers importing
WinRM resources, trusted hosts and certificate authentication. The Go API also
supports `client.AuthDigest` with a username and password.

### Using Kerberos Authentication (Cross-Platform)

`AuthKerberos` requires Kerberos throughout the exchange. The default
`AuthNegotiate` uses SSPI on Windows and checks for a mutually authenticated
Kerberos context. On other systems it uses the Go Kerberos provider. If the
default system Kerberos configuration is absent, `AuthNegotiate` can use NTLM with explicit password credentials over verified HTTPS. A
credential cache, keytab, explicit configuration or failed login disables this fallback. Use `AuthNTLM` to request
NTLM directly.

```go
cfg := client.DefaultConfig()
cfg.Username = "user"
cfg.Password = os.Getenv("PSRP_PASSWORD")
cfg.AuthType = client.AuthKerberos
cfg.Realm = "WIN.DOMAIN.COM"
cfg.Krb5ConfPath = "/etc/krb5.conf"
cfg.UseTLS = true
cfg.Port = 5986
```

With a file credential cache from `kinit` on non-Windows systems:

```go
cfg := client.DefaultConfig()
cfg.AuthType = client.AuthKerberos
cfg.Realm = "WIN.DOMAIN.COM"
cfg.Username = "user"
cfg.CCachePath = "/tmp/krb5cc_1000"
cfg.UseTLS = true
```

### Windows SSPI (Native Negotiate)

On Windows, the client can use the system's Negotiate provider:

```go
cfg := client.DefaultConfig()
cfg.Username = "DOMAIN\\user"
cfg.Password = os.Getenv("PSRP_PASSWORD")
cfg.AuthType = client.AuthNegotiate  // Uses Windows SSPI on Windows
cfg.UseTLS = true
```

### Keepalive & Timeouts

PowerShell Direct keepalives are disabled by default. With a positive
interval, each probe waits for its own reply. A busy guest reporting zero
free runspaces is responsive and resets the failure count. A failed write
or a missed reply counts once. After three consecutive failures the client
marks the session unhealthy and closes its socket so blocked operations can
exit. Reconnect explicitly or use the existing automatic reconnection policy.

Only one probe runs at a time. Allow enough time for the guest to reply
during heavy workloads. The timeout includes the write and the reply.
WSMan uses its own transport mechanisms.

```go
cfg := client.DefaultConfig()
// ... auth settings ...

// PowerShell Direct
cfg.KeepAliveInterval = 30 * time.Second
cfg.KeepAliveTimeout = 10 * time.Second
cfg.KeepAliveFailureLimit = 3

// WSMan Shell Idle Timeout (ISO8601 duration string)
// Defaults to "PT30M" (30 minutes) if unset.
// Example: Set to 1 hour
cfg.IdleTimeout = "PT1H"
```

### Choosing timeouts and delivery behavior

Set these fields before calling `client.New`. Each WSMan request has a deadline
of its server operation timeout plus five seconds for network delay. The
earliest of this deadline, the caller's context and `Config.Timeout` wins.
A normal one-second Receive timeout fault allows another poll. A stalled
request reaches its deadline after six seconds by default and returns an error.

| Config field | CLI option | Default and scope |
| --- | --- | --- |
| `RunspaceOpenTimeout` | `-open-timeout` | 1 minute for session setup |
| `PipelineChannelCapacity` | `-channel-capacity` | 100 records per stream for new and recovered pipelines. Each pipeline allocates seven queues. Zero selects the default, and valid explicit sizes are 1 to 65,536. |
| `PipelineChannelTimeout` | `-channel-timeout` | 5 seconds to deliver a record to a full stream before returning `ErrBufferFull` |
| `WSManOptions.Locale`, `DataLocale` | `-locale`, `-data-locale` | Shell messages use `en-US`. Data formatting follows the message locale unless specified separately. |
| `WSManOptions.OperationTimeout` | `-wsman-operation-timeout` | 60 seconds for requests such as Create, Command and Send |
| `WSManOptions.ReceiveTimeout` | `-wsman-receive-timeout` | 1 second per Receive poll. Polling continues after an empty response. |
| `HvSocketOptions.AuthTimeout` | `-hv-auth-timeout` | 10 seconds for the broker dial and each authentication stage separately |
| `HvSocketOptions.WriteTimeout` | `-hv-write-timeout` | 30 seconds per packet, including queueing, writing and waiting for its acknowledgment |
| `HvSocketOptions.ReadIdleTimeout` | `-hv-read-idle-timeout` | Disabled. A timeout during a handshake or a partial fragment can fail the session. |

PowerShell Direct reads broker replies through the first NUL byte. For
older brokers without a terminator, `HvSocketOptions.ReplyIdleTimeout`
(`-hv-reply-idle-timeout`) defaults to 250 ms. The two-stage Windows client
measures this gap without canceling the socket receive. A longer pause between
fragments can still truncate a reply. When the broker terminates both version
and token replies, enable `HvSocketOptions.RequireReplyTerminator`
(`-hv-require-terminator`) and leave the idle setting at zero.

HvSocket uses the shared out-of-process adapter. It waits for a matching
`CommandAck` before sending command data and for each `DataAck` before
sending another fragment for the same command. A graceful shutdown closes
commands before the session and waits for the corresponding `CloseAck` packets.

### Event polling and delivery

Use `client.SubscribeOptions.PullOptions` to tune the request sent to the
server. The request limits are independent of the local event queue.

| Field | CLI option | Default |
| --- | --- | --- |
| `PullOptions.MaxElements` | `-event-max-elements` | 100 items requested per response |
| `PullOptions.MaxTime` | `-event-max-time` | 5 seconds for the server to gather items |
| `PullOptions.OperationTimeout` | `-event-operation-timeout` | 20 seconds for the server to process a Pull |
| `PullTimeout` | `-event-pull-timeout` | 45 seconds for the client to wait per Pull |

Zero selects the default for each field. By default, the 20-second Pull
operation plus five seconds for network delay expires before the 45-second
client cap. Earlier HTTP, context and subscription deadlines still apply.
The general WSMan operation timeout does not affect Pull.

`client.SubscribeOptions` also accepts `EventBuffer`
(`-event-buffer`, 100 XML batches), `ErrorBuffer` (`-event-error-buffer`,
10 errors). A single queue slot holds a whole nonempty response batch.
The default policy drops the incoming batch when the queue fills.
`sub.DroppedBatches()` counts these drops even if the error queue is full.
The CLI warns on overflow, keeps reading, then reports the total and exits
with a failure status when the subscription ends. Setting
`OverflowPolicy` to `client.EventOverflowBlock` (`-event-block`) pauses
polling until space is available or the subscription ends. Server retention
and subscription expiry still apply.

Pass WQL as plain text. The client keeps quotes literal inside the filter
and escapes XML markup. On unsubscribe, it uses the resource URI returned
by the subscription manager, falling back to the original URI if omitted.
It sends the manager's selectors and identifier to the existing HTTP endpoint.
Check the error from `sub.Close()` even after receiving events.

### Proxy Configuration

Configure HTTP/HTTPS proxy for corporate environments:

```go
cfg := client.DefaultConfig()
// ... auth settings ...

// Set one of these values before client.New.
cfg.ProxyURL = "http://proxy.example.com:8080"
// cfg.ProxyURL = "direct" // Ignore environment proxy settings.
// cfg.ProxyURL = ""       // Use HTTP_PROXY, HTTPS_PROXY and NO_PROXY.
```

The CLI uses the same proxy settings. To specify a proxy or bypass the
environment for one connection, use one of these commands.

```sh
./psrp-client -server server.example.com -user 'EXAMPLE\alice' -ntlm \
    -proxy http://proxy.example.com:8080 -script 'Get-Date'

./psrp-client -server server.example.com -user 'EXAMPLE\alice' -ntlm \
    -proxy direct -script 'Get-Date'
```

## Logging

This library enables structured logging (DEBUG, INFO, WARN, ERROR) for both the
client logic and the underlying PSRP protocol.

### Logging Features

The library and CLI support enhanced structured logging with:

- **Level filtering**: debug, info, warn, error
- **Format control**: text (console-friendly) or json (machine-readable)
- **File output**: with built-in rotation and permissions hardening
- **Security**: Built-in redaction of secrets (passwords, tokens, hashes)

### CLI Logging

Use `-loglevel` to enable CLI logging. The first command logs to stderr.
The second writes JSON to a file in the current directory and suppresses
stderr logging.

```sh
./psrp-client -server server.example.com -user 'EXAMPLE\alice' -ntlm \
    -script 'Get-Date' -loglevel info

./psrp-client -server server.example.com -user 'EXAMPLE\alice' -ntlm \
    -script 'Get-Date' -loglevel info -logfile psrp.log -logformat json -quiet
```

Files rotate at 10 MiB with five backups by default. Add
`-logrotate-max-size 50 -logrotate-max-files 10` to adjust those limits.

### Environment Variables

The Go client reads `PSRP_LOG_LEVEL` when no logger is configured. The CLI
reads `PSRP_LOG_FILE` and `PSRP_LOG_FORMAT` when you supply `-loglevel`.

### Custom Logger

You can inject your own `slog.Logger` into the client:

```go
// Create a JSON logger
logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
    Level: slog.LevelInfo,
}))

// Set the logger on the client before connecting.
c.SetSlogLogger(logger)
```

## CLI Tool

Start with [Build and run](#build-and-run) to compile the client and run
`Get-Date` over HTTPS. Use `./psrp-client -h` for the available flags.

### Kerberos with a file cache

On macOS or Linux, use a valid ticket cache for the specified principal.
Replace the host, username, realm and cache path. If your configuration is
outside `/etc/krb5.conf`, set `KRB5_CONFIG` or supply `-krb5conf`.

```sh
./psrp-client -server server.example.com -user alice -kerberos \
    -realm EXAMPLE.COM -ccache /path/to/krb5cc -script 'Get-Service'
```

Windows uses SSPI. Omit `-ccache` and use `-kerberos` to require Kerberos.

### PowerShell Direct from a Hyper-V host

Run this in PowerShell on the Windows Hyper-V host with permission to
access the VM and the Hyper-V module installed. Replace the VM name and
local guest username. Enter the **guest** password when prompted.

```powershell
$vmId = (Get-VM -Name 'ExampleVM').VMId
.\psrp-client.exe -hvsocket -vmid $vmId -user alice -domain '.' -script 'Get-Date'
```

### Measuring pipeline input

`-bench-input N` sends the same prepared sequence individually and in a batch,
then checks the sequence and count on the server. It measures both sending and
full completion. WSMan counts successful HTTP writes for input and end-of-input,
including authentication if needed. Receive polls are excluded. PowerShell
Direct uses a socket and reports timings without an HTTP count.

### CLI Flags

| Flag | Description | Default |
| ---- | ----------- | ------- |
| `-server` | Trusted WinRM hostname or absolute URL | Required for WSMan |
| `-user` | Username | Required unless using Windows SSO |
| `-pass` | Password (prefer the prompt or `PSRP_PASSWORD`) | - |
| `-script` | PowerShell script or WinRS command | None |
| `-tls` | Use verified HTTPS | `true` |
| `-port` | WinRM port | 5986 HTTPS / 5985 HTTP |
| `-ntlm` | Require NTLM over verified HTTPS | `false` |
| `-kerberos` | Require Kerberos | `false` |
| `-realm` | Kerberos realm | `PSRP_REALM` |
| `-krb5conf` | Path to krb5.conf | `KRB5_CONFIG` or `/etc/krb5.conf` |
| `-ccache` | Kerberos credential cache on macOS or Linux | `KRB5CCNAME` or detection with `-kerberos` |
| `-spn` | Kerberos service principal name | `WSMAN/<host>` |
| `-insecure` | Skip TLS verification (incompatible with `-ntlm`) | `false` |
| `-timeout` | Operation timeout | `120s` |
| `-hvsocket` | Use HVSocket transport | `false` |
| `-vmid` | VM GUID for HVSocket | - |
| `-domain` | Domain for HVSocket auth | `.` |
| `-configname` | PowerShell configuration name | - |
| `-loglevel` | Log level (`debug`, `info`, `warn`, `error`) | - |
| `-keepalive` | HVSocket keepalive interval (e.g., `30s`) | `0` (disabled) |
| `-keepalive-timeout` | PowerShell Direct time limit per probe, including the reply | `10s` |
| `-keepalive-failures` | Consecutive failures before the client closes the unresponsive socket | `3` |
| `-idle-timeout` | WSMan Shell idle timeout (ISO8601, e.g. `PT1H`) | `PT30M` |
| `-max-runspaces` | Maximum concurrent pipelines | `1` |
| `-sessionid` | Explicit session ID for testing persistence | - |
| `-disconnect` | Disconnect after execution and leave the shell open | `false` |
| `-reconnect` | Reconnect to an existing ShellID with `-poolid` | - |
| `-poolid` | Original PSRP pool UUID for `-reconnect` | - |
| `-subscribe` | Subscribe to WMI events over WSMan using a WQL query | - |
| `-list-sessions` | List disconnected sessions on server | `false` |
| `-cleanup` | Remove disconnected sessions with `-list-sessions` | `false` |
| `-recover` | Recover a saved PSRP pipeline ID with `-restore-session` | - |
| `-async` | Detach a PowerShell `-script` with `-save-session` | `false` |
| `-save-session` | Save session and job IDs with `-async`, `-disconnect` or when recovering a saved pipeline | - |
| `-restore-session` | Restore state on the same target with a compatible transport | - |
| `-cbt` | Enable NTLM Channel Binding Tokens (Extended Protection) | `false` |
| `-auto-reconnect` | Enable automatic reconnection on failures | `false` |
| `-cmd` | Run `-script` with WinRS over WSMan | `false` |
| `-proxy` | HTTP proxy URL (use 'direct' to bypass) | env vars |
| `-logfile` | Write logs to file | stderr |
| `-logformat` | Log output format (`text` or `json`) | `text` |
| `-quiet` | Suppress stderr logging | `false` |
| `-logrotate-max-size` | Log rotation threshold in MiB, must be positive | `10` |
| `-logrotate-max-files` | Maximum backups to keep, zero keeps only the active file | `5` |
| `-copy` | Upload local file (`local=>remote`) | - |
| `-fetch` | Download remote file (`remote=>local`) | - |
| `-verify` | Verify transfer with SHA-256 checksums | `false` |
| `-chunk-size` | Bytes per chunk, 0 selects default | 262144 WSMan / 1048576 HVSocket |
| `-concurrency` | Transfer workers, 0 selects default | 4 WSMan / 2 HVSocket uploads, 1 download |
| `-no-overwrite` | Fail if destination exists | `false` |
| `-retry-attempts` | Total attempts including the first execution | `0` (disabled) |
| `-retry-delay` | Initial retry delay | `100ms` |
| `-retry-max-delay` | Maximum delay between attempts | `5s` |
| `-retry-max-duration` | Time limit across attempts | `0` (no extra limit) |
| `-idempotent` | Explicitly permit replay of an idempotent script | `false` |
| `-breaker-threshold` | Failures before the circuit opens, 0 disables | `5` |
| `-breaker-timeout` | Time before probing an open circuit | `30s` |
| `-bench-input` | Compare sending N items individually and in a batch | `0` |
| `-test-single` | Send N items individually to a PowerShell `-script` | `0` |
| `-test-batch` | Send N items in a batch to a PowerShell `-script` | `0` |
| `-test-concurrency` | Run N concurrent built-in commands | `0` |

Retries are disabled by default. The CLI requires `-retry-attempts` to be paired
with a synchronous PowerShell `-script` and `-idempotent`. Saved state is bound
to the original target and transport. Legacy state files containing output
paths are rejected. Detached command failures are reported during recovery.

## Package Structure

| Package | Description |
| ------- | ----------- |
| `client` | High-level API: `New()`, `Connect()`, `Execute()`, `Close()` |
| `powershell` | PSRP bridge, `WSManBackend`, `HvSocketBackend` |
| `wsman` | WSMan client, SOAP envelope builder, operations |
| `wsman/auth` | Basic, Digest, client certificates, NTLM, Negotiate and Kerberos |
| `wsman/transport` | HTTP/TLS transport layer |
| `hvsock` | Hyper-V Socket connectivity (Windows only) |
| `winrs` | Windows Remote Shell (cmd.exe) support |

## File Transfer

The client supports staged file transfers. Defaults are 256 KiB chunks for
WSMan and 1 MiB for HvSocket. Uploads use 4 WSMan or 2 HvSocket workers by
default. Downloads use 1. Downloaded local files are staged and size-checked
before publication. `-verify` adds SHA-256 verification. Staging does not
guarantee atomicity on every filesystem or prevent concurrent remote changes.

For this example, start with a local `src.bin` and a writable `C:\Temp`
directory on the server. Quote the path pair so the shell passes `=>`
literally. The upload uses 128 KiB chunks, below the 256 KiB WSMan limit.

```sh
./psrp-client -server server.example.com -user 'EXAMPLE\alice' -ntlm \
    -copy 'src.bin=>C:\Temp\dst.bin' -chunk-size 131072 -no-overwrite

./psrp-client -server server.example.com -user 'EXAMPLE\alice' -ntlm \
    -fetch 'C:\Temp\dst.bin=>dst.bin' -verify -no-overwrite
```

## WinRS (Windows Remote Shell)

For `cmd.exe` commands over WSMan, `-cmd` selects WinRS and `-script`
supplies the command. The client runs it through `cmd.exe /c`.

The server can finish a command without reporting an exit code. WinRS
releases the command and returns an error matching `winrs.ErrCommandFailed`
in that case. Low-level callers can use `wsman.ReceiveResult.Completed()`
and `ExitStatus()` to distinguish completion from a known status, including
a real exit code of -1. Use named fields in `ReceiveResult` literals to
accommodate the new `ExitCodeMissing` field.

```sh
./psrp-client -server server.example.com -user 'EXAMPLE\alice' -ntlm \
    -cmd -script 'dir /b C:\Windows'
```

A Go client that only needs WinRS can call `ConnectWSManOnly` without
opening a PowerShell runspace.

```go
if err := c.ConnectWSManOnly(ctx); err != nil {
    return err
}
result, err := c.ExecuteCmd(ctx, "dir /b C:\\Windows")
if err != nil {
    return err
}
fmt.Print(result.Stdout)
if result.ExitCode != 0 {
    return fmt.Errorf("dir exited with %d: %s", result.ExitCode, result.Stderr)
}
```

## Configuration

### WinRM Server Setup

On the target Windows server, check the listeners from an elevated
PowerShell session.

```powershell
winrm enumerate winrm/config/listener
```

If remoting is disabled, an administrator can enable it with
`Enable-PSRemoting -Force`. This changes the server's remoting and firewall
settings. The client's default HTTPS connection requires a separate HTTPS
listener on port 5986 with a trusted certificate matching the server
hostname.

Keep unencrypted traffic disabled.
Only enable port 5985 when using Kerberos with message protection.

### Tests

From the repository root, leave `PSRP_LIVE_INTEGRATION` unset to run
these checks without access to a remote server.

```sh
go test ./...
go test -tags=integration ./...
```

The second command includes the integration tests. For a dedicated
test environment, set `PSRP_LIVE_INTEGRATION=1`, `PSRP_TEST_USER` and
`PSRP_PASSWORD` from your secret store. Set `PSRP_TEST_SERVER` for WinRM with
verified HTTPS, or `PSRP_TEST_VMID` and optionally `PSRP_TEST_DOMAIN` for
PowerShell Direct on Windows. Only set `PSRP_MANUAL_RESTART=1` when planning
a manual WinRM service restart on that test server.

For a live WMI check, use the WinRM settings above with an account allowed
to subscribe to process events. Set `PSRP_TEST_DOMAIN` if needed for NTLM.
The test subscribes over verified HTTPS, starts one short-lived `cmd.exe`
on the test server, matches the process and parent IDs and unsubscribes.

```sh
go test -tags=integration -count=1 -run '^TestWMIProcessStart$' ./client
```

## Error Handling

```go
result, err := c.Execute(ctx, "Get-Process -Name nonexistent")
if err != nil {
    if errors.Is(err, client.ErrNotConnected) {
        return fmt.Errorf("connect before running a command: %w", err)
    }
    return err
}

if result.HadErrors {
    // PowerShell errors (non-terminating)
    for _, e := range result.Errors {
        fmt.Printf("PowerShell Error: %v\n", e)
    }
}
```

## Related Projects

<!-- markdownlint-disable MD013 -->
- [go-psrpcore](https://github.com/smnsjas/go-psrpcore) - Sans-IO PSRP protocol library
- [pypsrp](https://github.com/jborean93/pypsrp) - Python PSRP client (reference implementation)
<!-- markdownlint-enable MD013 -->

## License

MIT License - see [LICENSE](LICENSE) for details.
