// Package wsman implements a WS-Management (WSMan) client for communicating
// with WinRM endpoints.
//
// This package provides the transport layer for PowerShell Remoting Protocol (PSRP),
// handling SOAP envelope construction, WS-Addressing headers, and the core WSMan
// operations: Create, Delete, Command, Send, Receive, and Signal.
//
// # Subpackages
//
//   - auth: Basic, NTLM and Kerberos authentication
//   - transport: HTTP/TLS transport layer
//
// # WSMan Operations
//
// The following operations are supported for PSRP:
//
//   - Create: Open a RunspacePool shell
//   - Command: Create a Pipeline
//   - Send: Send PSRP fragments on stdin and host replies on pr
//   - Receive: Get PSRP fragments (stdout stream)
//   - Signal: Signal or terminate a command
//   - Disconnect, Reconnect and Connect: Manage disconnected sessions
//   - Delete: Close RunspacePool shell
//
// Shell operations that take an *[EndpointReference] require a non-nil
// reference. Pass the reference returned by a successful Create or
// CreateWinRSShell so the resource URI and selectors stay together.
package wsman
