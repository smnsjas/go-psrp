# Using go-psrp securely

## Choose the endpoint and authentication method

Start with `client.DefaultConfig()`. For a hostname, this selects WinRM over verified HTTPS on port 5986 with TLS 1.2 or newer. Use a trusted hostname covered by the server certificate. Keep `InsecureSkipVerify` false. See [Microsoft's WinRM security guidance](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security?view=powershell-7.7) and the [client's endpoint checks](../client/endpoint.go).

| Go setting | Behavior |
| --- | --- |
| `client.AuthKerberos` | Kerberos only. The CLI equivalent is `-kerberos`. Windows uses SSPI and can use the current Windows account. Other platforms require a username and a password, credential cache or keytab in the Go API. |
| `client.AuthNegotiate` | Default. The Windows provider requires mutual Kerberos authentication. If the non-Windows provider reports missing default Kerberos configuration, explicit username and password credentials can fall back to NTLM over verified HTTPS when neither a cache nor a keytab was supplied. A failed Kerberos login does not trigger this fallback. |
| `client.AuthNTLM` | Requires a username, password and verified HTTPS. Enable NTLM channel binding with `cfg.EnableCBT = true` or `-ntlm -cbt` in the CLI. |
| `client.AuthBasic` | Uses a username and password. Defaults to verified HTTPS. |
| `client.AuthDigest` | Requests a Digest challenge before sending SOAP. Defaults to verified HTTPS. |
| `client.AuthCertificate` | Requires a TLS client certificate, its signing key and a verified server certificate. Windows maps the certificate to a remote account. |

For example, this configuration selects the current Windows account and forbids NTLM fallback.

```go
cfg := client.DefaultConfig()
cfg.AuthType = client.AuthKerberos
```

Kerberos works over verified HTTPS. Kerberos over HTTP uses message protection. NTLM and explicit `EnableCBT` require verified HTTPS. The default Kerberos service principal is `WSMAN/<hostname>`. If an approved alias requires a different principal, set `cfg.TargetSPN` or `-spn` to the full registered service principal and retain certificate verification against the endpoint hostname.

[PowerShell Direct](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/powershell-direct) uses the local Hyper-V host and guest authentication. This client requires the VM GUID, a guest username and a password. WinRM listener and TLS options do not configure that transport.

## WinRM client policy

The Go API accepts a local [MS-WSMV client policy](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wsmv/583e8c5c-0ba0-461c-b7b3-73fccd412a7c). Construct the policy from protocol defaults or import trusted local WinRM resource XML. Never let a remote server choose the client's authentication policy.

```go
policy := wsman.DefaultClientConfig()
policy.Auth = wsman.ClientAuth{Kerberos: true}
cfg := client.DefaultConfig()
cfg.AuthType = client.AuthKerberos
cfg.WSManConfig = &policy
```

For a full Client resource, call `policy.ApplyResource(wsman.ResourceURIClientConfig, clientXML)`. For a separate Auth resource, use `wsman.ResourceURIClientAuth`. Check the returned error before creating a client. Each update replaces that resource. Omitted settings take protocol defaults, so use a complete Auth resource to preserve existing restrictions. Importing XML does not change Windows settings. The client does not read local policy automatically.

The endpoint URL takes precedence over the configured path and port. If the URL omits the port, an explicit `cfg.Port` takes precedence over the policy's default ports. The default prefix is `wsman`. The client adds `NetworkDelayMS` to each operation budget, including Receive and Pull. The default is 5000 ms. This setting overrides `WSManOptions.NetworkDelay`. Caller and HTTP deadlines may expire earlier.

The client checks the selected method before initializing authentication. Direct NTLM uses the Negotiate switch. Automatic Negotiate requires both Negotiate and Kerberos because it can select Kerberos. Explicit Kerberos needs only the Kerberos switch. The CredSSP flag is retained for XML compatibility. The client never initiates CredSSP or delegates credentials.

**Unencrypted HTTP is off by default.** Basic exposes the password and Digest leaves SOAP data readable. Both modes require an explicit authentication selection, HTTP, `AllowUnencrypted` and a matching `TrustedHosts` entry. Neither authenticates the server in this mode. Use verified HTTPS in production. Avoid wildcard trust. The client uses a direct connection for this exception and rejects explicit proxies and redirects. TrustedHosts cannot override failed TLS verification.

For mutual TLS, load a certificate and key using `tls.LoadX509KeyPair`, check the error and set `cfg.ClientCertificate` to the returned certificate's address. Set `cfg.AuthType = client.AuthCertificate`. Use `cfg.TLSRootCAs` for a private CA or leave it nil for system trust. Keep the key and chain immutable while in use. Direct connections and HTTP CONNECT are supported. HTTPS proxies are refused to avoid presenting the client certificate to the proxy. The server must request the certificate and support certificate mapping.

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
