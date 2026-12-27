// Package mcpclient is a small MCP stdio client. It speaks the stateless
// 2026-07-28 revision and falls back to the initialize handshake of 2025-11-25.
package mcpclient

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/gnnyi/holdpoint/internal/wire"
)

const (
	Modern = "2026-07-28"
	Legacy = "2025-11-25"
)

// Client is a connection to one server process.
type Client struct {
	Version      string // negotiated protocol revision
	Instructions string

	cmd *exec.Cmd
	in  io.WriteCloser

	wmu sync.Mutex // one writer at a time

	mu      sync.Mutex
	next    int64
	waiting map[string]chan wire.Object
	closed  chan struct{}
}

// RPCError is a JSON-RPC error answer.
type RPCError struct {
	Code    string
	Message string
}

func (e *RPCError) Error() string { return "server error " + e.Code + ": " + e.Message }

// Start launches a server and negotiates the protocol version. The server's
// stderr goes to stderr.
func Start(ctx context.Context, command []string, env []string, stderr io.Writer) (*Client, error) {
	c, err := Launch(command, env, stderr)
	if err != nil {
		return nil, err
	}
	if err := c.negotiate(ctx); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// Launch starts the process without any handshake.
func Launch(command []string, env []string, stderr io.Writer) (*Client, error) {
	if len(command) == 0 {
		return nil, errors.New("no server command given")
	}
	cmd := exec.Command(command[0], command[1:]...)
	cmd.Env, cmd.Stderr = env, stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	c := &Client{cmd: cmd, in: in, waiting: map[string]chan wire.Object{}, closed: make(chan struct{})}
	go c.read(bufio.NewReader(out))
	return c, nil
}

func (c *Client) read(r *bufio.Reader) {
	defer close(c.closed)
	for {
		line, err := wire.ReadLine(r, 8<<20)
		if err != nil {
			return
		}
		msg, err := wire.Parse(line)
		if err != nil {
			continue
		}
		if _, isCall := msg["method"]; isCall {
			continue // notifications and server requests are not used here
		}
		key, _ := wire.Canonical(msg["id"])
		c.mu.Lock()
		ch := c.waiting[string(key)]
		delete(c.waiting, string(key))
		c.mu.Unlock()
		if ch != nil {
			ch <- msg // buffered
		}
	}
}

// WriteRaw sends one line as is.
func (c *Client) WriteRaw(line string) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_, err := io.WriteString(c.in, line+"\n")
	return err
}

func (c *Client) write(msg wire.Object) error {
	b, err := wire.Canonical(msg)
	if err != nil {
		return err
	}
	return c.WriteRaw(string(b))
}

// Request sends a request and waits for its result. If ctx ends first the
// server is told to stop.
func (c *Client) Request(ctx context.Context, method string, params wire.Object) (wire.Object, error) {
	full := wire.Object{}
	for k, v := range params {
		full[k] = v
	}
	if c.Version == Modern {
		full["_meta"] = meta()
	}
	ch := make(chan wire.Object, 1)
	c.mu.Lock()
	c.next++
	id := c.next
	key := fmt.Sprint(id)
	c.waiting[key] = ch
	c.mu.Unlock()
	if err := c.write(wire.Object{"jsonrpc": "2.0", "id": id, "method": method, "params": full}); err != nil {
		return nil, err
	}
	var msg wire.Object
	select {
	case msg = <-ch:
	case <-c.closed:
		select { // the answer may have arrived just before the exit
		case msg = <-ch:
		default:
			return nil, errors.New("server closed the connection")
		}
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.waiting, key)
		c.mu.Unlock()
		c.write(wire.Object{"jsonrpc": "2.0", "method": "notifications/cancelled",
			"params": wire.Object{"requestId": id, "reason": ctx.Err().Error()}})
		return nil, ctx.Err()
	}
	if e, ok := msg["error"].(wire.Object); ok {
		text, _ := e["message"].(string)
		return nil, &RPCError{Code: fmt.Sprint(e["code"]), Message: text}
	}
	result, ok := msg["result"].(wire.Object)
	if !ok {
		return nil, errors.New("server sent a malformed result")
	}
	return result, nil
}

func meta() wire.Object {
	return wire.Object{
		"io.modelcontextprotocol/protocolVersion":    Modern,
		"io.modelcontextprotocol/clientInfo":         wire.Object{"name": "holdpoint", "version": "0.1.0"},
		"io.modelcontextprotocol/clientCapabilities": wire.Object{},
	}
}

// negotiate probes with server/discover, as the specification recommends on
// stdio, and treats any failure as a sign of an older server.
func (c *Client) negotiate(ctx context.Context) error {
	c.Version = Modern
	probe, cancel := context.WithTimeout(ctx, 5*time.Second)
	result, err := c.Request(probe, "server/discover", nil)
	cancel()
	if err == nil {
		versions, _ := result["supportedVersions"].([]any)
		for _, v := range versions {
			if v == Modern {
				c.Instructions, _ = result["instructions"].(string)
				return nil
			}
		}
	}
	return c.Initialize(ctx)
}

// Initialize performs the handshake of older protocol revisions.
func (c *Client) Initialize(ctx context.Context) error {
	c.Version = Legacy
	result, err := c.Request(ctx, "initialize", wire.Object{
		"protocolVersion": Legacy,
		"capabilities":    wire.Object{},
		"clientInfo":      wire.Object{"name": "holdpoint", "version": "0.1.0"},
	})
	if err != nil {
		return fmt.Errorf("handshake failed: %w", err)
	}
	c.Instructions, _ = result["instructions"].(string)
	return c.write(wire.Object{"jsonrpc": "2.0", "method": "notifications/initialized"})
}

// Tools lists every tool definition, following pagination.
func (c *Client) Tools(ctx context.Context) ([]wire.Object, error) {
	var out []wire.Object
	params := wire.Object{}
	for range 100 {
		result, err := c.Request(ctx, "tools/list", params)
		if err != nil {
			return nil, err
		}
		list, _ := result["tools"].([]any)
		for _, t := range list {
			obj, ok := t.(wire.Object)
			if !ok {
				return nil, errors.New("server sent a malformed tool list")
			}
			out = append(out, obj)
		}
		cursor, _ := result["nextCursor"].(string)
		if cursor == "" {
			return out, nil
		}
		params = wire.Object{"cursor": cursor}
	}
	return nil, errors.New("tool list does not end")
}

// Call runs a tool and returns its text output.
func (c *Client) Call(ctx context.Context, name string, args any) (text string, isError bool, err error) {
	raw, err := json.Marshal(args)
	if err != nil {
		return "", false, err
	}
	result, err := c.Request(ctx, "tools/call", wire.Object{"name": name, "arguments": json.RawMessage(raw)})
	if err != nil {
		return "", false, err
	}
	var parts []string
	content, _ := result["content"].([]any)
	for _, item := range content {
		if obj, ok := item.(wire.Object); ok && obj["type"] == "text" {
			s, _ := obj["text"].(string)
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, "\n"), result["isError"] == true, nil
}

// Close ends the session: close stdin, wait, then kill.
func (c *Client) Close() error {
	c.in.Close()
	select {
	case <-c.closed:
	case <-time.After(5 * time.Second):
		c.cmd.Process.Kill()
		<-c.closed
	}
	return c.cmd.Wait()
}

// Kill stops the process at once, as a crash would.
func (c *Client) Kill() {
	c.cmd.Process.Kill()
	<-c.closed
	c.cmd.Wait()
}
