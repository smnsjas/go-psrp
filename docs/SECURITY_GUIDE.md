# Security Best Practices for go-psrp

This document outlines security considerations and best practices when using the go-psrp library.

## Credentials and logging

Avoid putting credentials in source code or command-line arguments, where they
may be retained in shell history or process listings. Prefer a secret store,
prompted CLI input, environment variables, or an existing Kerberos ticket.
Avoid embedding secrets in scripts and review logging configuration before
using debug-level logs.

## Security Features

### TLS Configuration

The client defaults to verified HTTPS and TLS 1.2 or newer:

- **Minimum TLS version**: TLS 1.2
- **Certificate validation**: Enabled by default
- Disabling verification prevents the use of Basic, NTLM and explicit channel binding.

### Authentication Options

The library supports multiple authentication methods with different security characteristics:

1. **Kerberos** is strict Kerberos, with no NTLM fallback. Windows uses the
   Kerberos SSP; other platforms use the pure Go upstream Kerberos library.
2. **Negotiate** requires a mutually authenticated Kerberos exchange on
   Windows. If the default system Kerberos configuration is absent,
   explicit password credentials without a cache or keytab can fall back to
   NTLM over verified HTTPS. Use `AuthKerberos` to disallow this.
3. **NTLM** requires verified HTTPS. Enable channel binding with `cfg.EnableCBT = true`.
4. **Basic** requires verified HTTPS.

```go
// Windows Kerberos with the current user
cfg := client.DefaultConfig()
cfg.AuthType = client.AuthKerberos

// Explicit NTLM over verified HTTPS
cfg.AuthType = client.AuthNTLM
cfg.EnableCBT = true
cfg.UseTLS = true

// Never use Basic over HTTP.
```

### Session State Protection

Save state in a private, trusted directory. State files use owner-only
permissions on Unix. On Windows, restrict the directory ACL. State holds
session identifiers and the mapping between pipelines and remote commands.
Use the same endpoint and configuration when restoring.

```go
err := c.SaveState("/path/to/state.json")
```

## Best Practices

### 1. Always Use TLS in Production

```go
cfg := client.DefaultConfig()
cfg.UseTLS = true
cfg.Port = 5986
cfg.InsecureSkipVerify = false  // Default, ensure cert validation
```

### 2. Use NTLM only when required

```go
cfg.AuthType = client.AuthNTLM
cfg.EnableCBT = true  // Requires HTTPS
cfg.UseTLS = true
```

### 3. Avoid Hardcoding Credentials

Use environment variables or secure credential stores:

```go
// Good: Use environment variables
cfg.Username = os.Getenv("PSRP_USERNAME")
cfg.Password = os.Getenv("PSRP_PASSWORD")

// Better: Use Kerberos with credential cache
cfg.AuthType = client.AuthKerberos
cfg.CCachePath = os.Getenv("KRB5CCNAME")
```

### 4. Sanitize User Input

When constructing PowerShell scripts from user input, validate and sanitize:

```go
// Avoid: Direct string interpolation
script := fmt.Sprintf("Get-User -Name %s", userInput)  // Dangerous!

// Better: Use parameters or validation
if !isValidUsername(userInput) {
    return errors.New("invalid username")
}
// Then use Execute() which handles encoding safely
```

### 5. Control Logging Verbosity

In production, avoid verbose logging that might expose sensitive data:

```go
// Development
os.Setenv("PSRP_LOG_LEVEL", "debug")

// Production - minimal logging
os.Setenv("PSRP_LOG_LEVEL", "warn")
```

### 6. Secure Session Files

Protect session state files with appropriate permissions:

```bash
# Unix/Linux - state files automatically created with 0600
chmod 600 /path/to/session-state.json

# Avoid storing in world-readable locations
# Good: /home/user/.psrp/
# Bad:  /tmp/ (unless you control permissions)
```

### 7. Handle Errors Securely

Don't expose sensitive information in error messages:

```go
result, err := client.Execute(ctx, script)
if err != nil {
    // Good: Generic error message
    log.Error("Command execution failed")
    
    // Avoid: Exposing script content or credentials
    // log.Errorf("Failed to run: %s", script)  // Bad!
}
```

## Security Checklist

- [ ] TLS enabled (`cfg.UseTLS = true`)
- [ ] Certificate validation enabled (`cfg.InsecureSkipVerify = false`)
- [ ] Use `AuthKerberos` when NTLM fallback must be forbidden
- [ ] CBT enabled when using NTLM (`cfg.EnableCBT = true`)
- [ ] Credentials not hardcoded in source code
- [ ] Logging level appropriate for environment
- [ ] Session state files protected (0600 permissions)
- [ ] User input validated before use in scripts
- [ ] Error messages don't leak sensitive data

## Reporting Security Issues

If you discover a security vulnerability, please report it to the maintainers privately before public disclosure. See SECURITY.md for contact information and our responsible disclosure policy.

## Security Updates

This library follows semantic versioning. Security fixes are released as patch versions and should be applied promptly:

```bash
# Check for updates
go get -u github.com/smnsjas/go-psrp

# Or pin to latest patch version
go get github.com/smnsjas/go-psrp@latest
```

## References

- [Microsoft PowerShell Remoting Protocol (MS-PSRP)](https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-psrp/)
- [WS-Management Protocol (MS-WSMV)](https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-wsmv/)
- [OWASP Secure Coding Practices](https://owasp.org/www-project-secure-coding-practices-quick-reference-guide/)
