// Package psrp provides a PowerShell Remoting Protocol (PSRP) client
// for WinRM and PowerShell Direct.
//
// This package builds upon go-psrpcore (the protocol logic) by adding:
//   - WSMan/WinRM transport layer (HTTP/HTTPS with SOAP)
//   - Kerberos, NTLM and Basic authentication
//   - PowerShell Direct over Hyper-V sockets on Windows
//   - High-level client API for easy PowerShell remoting
//
// # Architecture
//
// The library is organized into layers:
//
//	┌─────────────────────────────────────────────────────────┐
//	│  client/       High-level convenience API               │
//	├─────────────────────────────────────────────────────────┤
//	│  powershell/   RunspacePool + Pipeline management       │
//	├─────────────────────────────────────────────────────────┤
//	│  wsman/        WinRM           hvsock/   Hyper-V        │
//	├─────────────────────────────────────────────────────────┤
//	│  go-psrpcore   Sans-IO PSRP protocol (external)         │
//	└─────────────────────────────────────────────────────────┘
//
// # Quick Start
//
// This example uses the client package in a function returning an error.
//
//	cfg := client.DefaultConfig()
//	cfg.Username = "user@example.com"
//	cfg.Password = os.Getenv("PSRP_PASSWORD")
//
//	c, err := client.New("server.example.com", cfg)
//	if err != nil {
//	    return err
//	}
//	defer c.Close(context.Background())
//
//	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
//	defer cancel()
//	if err := c.Connect(ctx); err != nil {
//	    return err
//	}
//	result, err := c.Execute(ctx, "Get-Process | Select-Object -First 5")
//	if err != nil {
//	    return err
//	}
//	if result.HadErrors {
//	    return fmt.Errorf("PowerShell reported %d errors", len(result.Errors))
//	}
//	fmt.Println("Output:", result.Output)
//
// # Concurrency & Multiplexing
//
// To limit concurrent pipelines and queued requests, set these fields before
// calling client.New. The server must support the requested concurrency.
//
//	cfg.MaxRunspaces = 5  // Allow 5 concurrent commands
//	cfg.MaxQueueSize = 100 // Queue up to 100 requests if all slots are busy
//
// # Streaming Output
//
// Use client.Client.ExecuteStream to consume records as they arrive. Drain
// all seven channels concurrently, including streams you plan to discard.
// Call Wait to release the pipeline slot and join your readers before using
// their results. The input example in cmd/psrp-client/input.go shows how to
// drain every stream while sending input.
//
// # Reconnecting to a WinRM shell
//
// A new client needs the original pool ID as well as the shell ID. Save
// the state before disconnecting. Keep the state file private.
//
//	if err := c.SaveState(path); err != nil {
//	    return err
//	}
//	if err := c.Disconnect(ctx); err != nil {
//	    return err
//	}
//
// After restarting, use the same trusted target and configuration.
//
//	state, err := client.LoadState(path)
//	if err != nil {
//	    return err
//	}
//	c2, err := client.New("server.example.com", cfg)
//	if err != nil {
//	    return err
//	}
//	defer c2.Close(context.Background())
//	if err := c2.ReconnectSession(ctx, state); err != nil {
//	    return err
//	}
//
// Recover a saved asynchronous job with c2.RecoverPipelineOutput using
// state.ShellID and its PSRP pipeline ID from state.PipelineIDs.
package psrp
