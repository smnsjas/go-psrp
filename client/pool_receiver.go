package client

import (
	"context"
	"errors"

	"github.com/smnsjas/go-psrp/powershell"
	"github.com/smnsjas/go-psrp/wsman"
	"github.com/smnsjas/go-psrpcore/messages"
	"github.com/smnsjas/go-psrpcore/runspace"
)

// UserEvents subscribes to PSRP USER_EVENT records for the current pool.
// Subscribe before requesting remote event forwarding. The bounded channel
// belongs to this session. Subscribe again after reconnecting.
func (c *Client) UserEvents() (<-chan *messages.Message, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.psrpPool == nil || !c.connectionHealthyLocked() {
		return nil, ErrNotConnected
	}
	return c.psrpPool.UserEvents(), nil
}

// startPoolReceiver registers the dispatcher before the client is published.
// The caller holds c.mu. The receiver has a separate lifetime from commands.
func (c *Client) startPoolReceiver(pool *runspace.Pool, b powershell.RunspaceBackend) error {
	result, err := pool.StartPoolReceiver()
	if err != nil {
		return err
	}
	done := make(chan struct{})
	c.receiverDone = done
	go func() {
		defer close(done)
		cause := <-result
		// Synchronize with operations admitted just before the pool broke.
		// No later operation can pass connectionHealthyLocked.
		c.mu.Lock()
		attached := c.psrpPool == pool && !c.closed
		if attached {
			c.endSession()
			if pool.State() == runspace.StateDisconnected {
				c.connected = false
			}
		}
		c.mu.Unlock()
		if !attached || pool.State() != runspace.StateBroken {
			return
		}
		// A lost connection does not authorize deleting a recoverable shell.
		if !wsman.IsFault(cause) && !errors.Is(cause, runspace.ErrProtocolViolation) {
			return
		}
		c.operations.Wait()
		ctx, cancel := cleanupContext(context.Background())
		defer cancel()
		if err := b.Close(ctx); err != nil && !errors.Is(err, powershell.ErrPoolNotOpened) {
			c.logWarn("Closing failed WSMan pool (%T)", err)
		}
	}()
	return nil
}

// Only lifecycle operations replace the session or release authentication.
func (c *Client) stopPoolReceiver(ctx context.Context) error {
	if c.receiverDone == nil {
		return nil
	}
	err := c.psrpPool.Close(ctx)
	if err != nil {
		// A server may announce Closing without ever sending Closed.
		c.psrpPool.Fail(err)
	}
	c.joinPoolReceiver()
	return err
}

func (c *Client) joinPoolReceiver() {
	if c.receiverDone != nil {
		<-c.receiverDone
		c.receiverDone = nil
	}
}
