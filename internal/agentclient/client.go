// Package agentclient is the API-side client of the agent socket protocol.
package agentclient

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/hostrix/hostrix/internal/crypto"
	"github.com/hostrix/hostrix/internal/proto"
)

// Caller is what handlers depend on; tests substitute a fake.
type Caller interface {
	Call(ctx context.Context, action string, actor proto.Actor, args, out any) error
}

type Client struct {
	Socket string
	Key    []byte
	seq    atomic.Uint64
}

// New returns a client for the given socket and shared key.
func New(socket string, key []byte) *Client { return &Client{Socket: socket, Key: key} }

// Call sends one signed request and decodes the result into out (may be nil). Agent errors are
// returned as *proto.Error.
func (c *Client) Call(ctx context.Context, action string, actor proto.Actor, args, out any) error {
	raw, err := json.Marshal(args)
	if err != nil {
		return err
	}
	req := &proto.Request{ID: strconv.FormatUint(c.seq.Add(1), 10), Action: action, Args: raw, Actor: actor,
		TS: time.Now().Unix(), Nonce: crypto.RandomToken(16)}
	req.Sign(c.Key)

	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", c.Socket)
	if err != nil {
		return fmt.Errorf("agent unavailable: %w", err)
	}
	defer func() { _ = conn.Close() }()
	deadline := time.Now().Add(150 * time.Second)
	if dl, ok := ctx.Deadline(); ok {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	if err := proto.WriteFrame(conn, req); err != nil {
		return err
	}
	var resp proto.Response
	if err := proto.ReadFrame(conn, &resp); err != nil {
		return fmt.Errorf("agent reply: %w", err)
	}
	if !resp.OK {
		if resp.Error != nil {
			return resp.Error
		}
		return fmt.Errorf("agent returned failure without error")
	}
	if out != nil && len(resp.Result) > 0 {
		return json.Unmarshal(resp.Result, out)
	}
	return nil
}
