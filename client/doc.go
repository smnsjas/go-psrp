// Package client provides a high-level convenience API for PowerShell remoting.
//
// The client manages the connection and runspace pool over WSMan or
// PowerShell Direct (HvSocket).
//
// # Failure handling
//
// [DefaultConfig] leaves all three failure policies disabled.
// [ReconnectPolicy] restores connectivity without replaying commands.
// [RetryPolicy] allows [Client.Execute] to resubmit a script after a
// transient failure, even if the server may already have run it. Enable
// retries only for idempotent scripts. [CircuitBreakerPolicy] can block
// [Client.Connect] and individual [Client.Execute] attempts after repeated
// failures.
//
// # Quick Start
//
//	ctx := context.Background()
//	cfg := client.DefaultConfig()
//	cfg.Username = "administrator"
//	cfg.Password = os.Getenv("PSRP_PASSWORD")
//	cfg.UseTLS = true
//
//	c, err := client.New("server.example.com", cfg)
//	if err != nil {
//	    log.Print(err)
//	    return
//	}
//	defer c.Close(ctx)
//
//	if err := c.Connect(ctx); err != nil {
//	    log.Print(err)
//	    return
//	}
//
//	result, err := c.Execute(ctx, "Get-Process")
//	if err != nil {
//	    log.Print(err)
//	    return
//	}
//	for _, obj := range result.Output {
//	    fmt.Println(obj)
//	}
package client
