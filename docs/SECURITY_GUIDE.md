# Using go-psrp securely

## Choose the endpoint and authentication method

Start with `client.DefaultConfig()`. For a hostname, this selects WinRM over verified HTTPS on port 5986 with TLS 1.2 or newer. Use a trusted hostname covered by the server certificate. Keep `InsecureSkipVerify` false. See [Microsoft's WinRM security guidance](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security?view=powershell-7.7) and the [client's endpoint checks](../client/endpoint.go).

| Go setting | Behavior |
| --- | --- |
| `client.AuthKerberos` | Kerberos only. The CLI equivalent is `-kerberos`. Windows uses SSPI and can use the current Windows account. Other platforms require a username and a password, credential cache or keytab in the Go API. |
| `client.AuthNegotiate` | Default. The Windows provider requires mutual Kerberos authentication. If the non-Windows provider reports missing default Kerberos configuration, explicit username and password credentials can fall back to NTLM over verified HTTPS when neither a cache nor a keytab was supplied. A failed Kerberos login does not trigger this fallback. |
| `client.AuthNTLM` | Requires a username, password and verified HTTPS. Enable NTLM channel binding with `cfg.EnableCBT = true` or `-ntlm -cbt` in the CLI. |
| `client.AuthBasic` | Requires a username, password and verified HTTPS. Available through the Go API. |

For example, this configuration selects the current Windows account and forbids NTLM fallback.

```go
cfg := client.DefaultConfig()
cfg.AuthType = client.AuthKerberos
```

Kerberos works over verified HTTPS. If using HTTP, the client requires Kerberos message protection. Basic, NTLM and explicit `EnableCBT` all require verified HTTPS. The default Kerberos service principal is `WSMAN/<hostname>`. If an approved alias requires a different principal, set `cfg.TargetSPN` or `-spn` to the full registered service principal and retain certificate verification against the endpoint hostname.

[PowerShell Direct](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/powershell-direct) uses the local Hyper-V host and guest authentication. This client requires the VM GUID, a guest username and a password. WinRM listener and TLS options do not configure that transport.

## Keep scripts separate from untrusted input

`Client.Execute` runs the supplied PowerShell source. Encoding a script for transport preserves its meaning, including any commands introduced by string interpolation. Choose fixed scripts for supported operations and reject unknown choices. For example, in a function returning `(*client.Result, error)` with a connected client `c`, select the script from an allowlist.

```go
switch operation {
case "time":
    return c.Execute(ctx, "Get-Date")
case "version":
    return c.Execute(ctx, "$PSVersionTable.PSVersion")
default:
    return nil, errors.New("unsupported operation")
}
```

When values must vary, use a typed interface that passes data separately, or validate a narrow type before formatting it. Avoid evaluating input with `Invoke-Expression`. See [Microsoft's script injection guidance](https://learn.microsoft.com/en-us/powershell/scripting/security/preventing-script-injection?view=powershell-7.5).

## Protect credentials, output and state

- Use an account with the permissions needed for the task. Prefer existing Kerberos credentials or a protected secret store. When a password is required, the CLI can prompt for it. Avoid `-pass`, hardcoded secrets and secrets in `-script`. The CLI reads `PSRP_PASSWORD` before prompting, so limit its lifetime and scope if you use it.
- Treat output, errors and diagnostic logs as sensitive. Keep debug logging off unless needed. Review log destinations and redact personal data, authentication material, identifiers and script output before sharing. A redacted configuration field cannot protect text written by a remote script.
- Store saved [session state](../client/session_state.go) in a trusted private directory. The file contains session identifiers and recovery mappings. The client creates a private temporary file and renames it into place. On Windows, restrict the directory's access control list. Restore only files you trust, using the original target and configuration.
- Review the outcome before retrying an operation with side effects. A timeout or lost response can occur after a server starts work. See the [saved-session recovery example](bugs/async-reconnect-failure.md).

Report security concerns privately to the maintainers. Exclude credentials, ticket caches, private keys, session files and unredacted traces from public issues.
