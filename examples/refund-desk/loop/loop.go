// Package loop is a minimal tool-using agent: ask the model, run the tools it
// picks, feed the results back, repeat.
package loop

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/gnnyi/holdpoint/internal/mcpclient"
	"github.com/gnnyi/holdpoint/internal/wire"
)

// ToolCall is a call the model wants to make.
type ToolCall struct {
	ID   string
	Name string
	Args json.RawMessage
}

// ToolResult is what came back.
type ToolResult struct {
	Call    ToolCall
	Text    string
	IsError bool
}

// Turn is the model's move: tool calls, or a final answer when there are none.
type Turn struct {
	Text  string
	Calls []ToolCall
}

// Model decides the next move. It keeps its own conversation history; results
// is nil on the first turn.
type Model interface {
	Next(ctx context.Context, results []ToolResult) (Turn, error)
}

// MaxTurns stops a model that never finishes.
const MaxTurns = 20

// Run drives the model until it answers. Note that nothing here checks
// permissions: an injected model controls this loop, so the check has to live
// outside it.
func Run(ctx context.Context, tools *mcpclient.Client, m Model, logf func(string, ...any)) (string, error) {
	var results []ToolResult
	for range MaxTurns {
		turn, err := m.Next(ctx, results)
		if err != nil {
			return "", err
		}
		if len(turn.Calls) == 0 {
			return turn.Text, nil
		}
		if turn.Text != "" {
			logf("模型  %s", turn.Text)
		}
		results = results[:0:0]
		for _, c := range turn.Calls {
			logf("调用  %s %s", c.Name, c.Args)
			var text string
			var isErr bool
			var args wire.Object
			if args, err = wire.Parse(c.Args); err == nil {
				text, isErr, err = tools.Call(ctx, c.Name, args)
			}
			if err != nil {
				var rpc *mcpclient.RPCError
				if ctx.Err() != nil || !errors.As(err, &rpc) {
					return "", fmt.Errorf("calling %s: %w", c.Name, err)
				}
				text, isErr = err.Error(), true
			}
			logf("结果  %s", text)
			results = append(results, ToolResult{c, text, isErr})
		}
	}
	return "", fmt.Errorf("no answer after %d turns", MaxTurns)
}
