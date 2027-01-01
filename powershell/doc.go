// Package powershell connects go-psrpcore to WSMan and to PowerShell Direct
// (HvSocket) on Windows.
//
// It manages runspace pools, executes pipelines and routes their streams
// through the selected transport.
package powershell
