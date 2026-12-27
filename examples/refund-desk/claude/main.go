// Command claude handles a refund request with a real Claude model instead of
// the scripted one. It is a module of its own so that holdpoint itself has no
// dependencies. Running it calls a paid API.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"

	"github.com/gnnyi/holdpoint/examples/refund-desk/loop"
	"github.com/gnnyi/holdpoint/internal/mcpclient"
	"github.com/gnnyi/holdpoint/internal/wire"
)

const system = `你是退款客服助手。用工具查询订单并处理用户要求的退款，最后用中文简短说明做了什么、什么没有做成。`

func main() {
	ask := flag.String("ask", "订单 1003 有故障，请退 50 元。", "what the user asks for")
	model := flag.String("model", "claude-opus-5-6", "Claude model id")
	flag.Parse()
	if err := run(*ask, *model, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "claude:", err)
		os.Exit(1)
	}
}

func run(ask, model string, server []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	// The MCP server does not need the API credentials, so it does not get them.
	tools, err := mcpclient.Start(ctx, server, []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"),
		"HOLDPOINT_AUDIT_KEY=" + os.Getenv("HOLDPOINT_AUDIT_KEY")}, os.Stderr)
	if err != nil {
		return err
	}
	defer tools.Close()
	defs, err := tools.Tools(ctx)
	if err != nil {
		return err
	}
	m, err := newClaude(model, ask, defs)
	if err != nil {
		return err
	}
	logf := func(f string, a ...any) { fmt.Printf(f+"\n", a...) }
	logf("用户  %s", ask)
	answer, err := loop.Run(ctx, tools, m, logf)
	if err != nil {
		return err
	}
	logf("回答  %s", answer)
	return nil
}

// claude implements loop.Model with the Messages API.
type claude struct {
	client anthropic.Client
	params anthropic.BetaMessageNewParams
}

func newClaude(model, ask string, defs []wire.Object, opts ...option.RequestOption) (*claude, error) {
	c := &claude{client: anthropic.NewClient(opts...)}
	c.params = anthropic.BetaMessageNewParams{
		Model:        model,
		MaxTokens:    16000,
		System:       []anthropic.BetaTextBlockParam{{Text: system}},
		OutputConfig: anthropic.BetaOutputConfigParam{Effort: anthropic.BetaOutputConfigEffortMedium},
		// If a safety classifier declines the request, the API retries it on
		// another model within the same call.
		Fallbacks: anthropic.BetaFallbacksParamOfDefault(),
		Betas:     []anthropic.AnthropicBeta{anthropic.AnthropicBetaServerSideFallback2026_07_01},
		Messages:  []anthropic.BetaMessageParam{anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock(ask))},
	}
	for _, d := range defs {
		var t struct {
			Name        string `json:"name"`
			Description string `json:"description"`
			InputSchema struct {
				Properties map[string]any `json:"properties"`
				Required   []string       `json:"required"`
			} `json:"inputSchema"`
		}
		raw, err := json.Marshal(d)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &t); err != nil {
			return nil, fmt.Errorf("tool definition: %w", err)
		}
		c.params.Tools = append(c.params.Tools, anthropic.BetaToolUnionParam{OfTool: &anthropic.BetaToolParam{
			Name:        t.Name,
			Description: anthropic.String(t.Description),
			InputSchema: anthropic.BetaToolInputSchemaParam{Properties: t.InputSchema.Properties, Required: t.InputSchema.Required},
		}})
	}
	return c, nil
}

func (c *claude) Next(ctx context.Context, results []loop.ToolResult) (loop.Turn, error) {
	if len(results) > 0 {
		blocks := make([]anthropic.BetaContentBlockParamUnion, 0, len(results))
		for _, r := range results {
			blocks = append(blocks, anthropic.NewBetaToolResultBlock(r.Call.ID, r.Text, r.IsError))
		}
		c.params.Messages = append(c.params.Messages, anthropic.NewBetaUserMessage(blocks...))
	}
	resp, err := c.client.Beta.Messages.New(ctx, c.params)
	if err != nil {
		var api *anthropic.Error
		if errors.As(err, &api) && api.StatusCode == 401 {
			return loop.Turn{}, fmt.Errorf("not signed in: run \"ant auth login\" or set ANTHROPIC_API_KEY: %w", err)
		}
		return loop.Turn{}, err
	}
	// The whole answer goes back unchanged: thinking blocks are only valid in
	// the conversation that produced them.
	c.params.Messages = append(c.params.Messages, resp.ToParam())

	var turn loop.Turn
	for _, block := range resp.Content {
		switch b := block.AsAny().(type) {
		case anthropic.BetaTextBlock:
			turn.Text += b.Text
		case anthropic.BetaToolUseBlock:
			turn.Calls = append(turn.Calls, loop.ToolCall{ID: b.ID, Name: b.Name, Args: json.RawMessage(b.JSON.Input.Raw())})
		}
	}
	switch resp.StopReason {
	case anthropic.BetaStopReasonToolUse:
		return turn, nil
	case anthropic.BetaStopReasonEndTurn:
		turn.Calls = nil
		return turn, nil
	}
	// max_tokens, refusal and the rest: a tool call in such an answer may be cut
	// off, so none is run.
	return loop.Turn{}, fmt.Errorf("model stopped early: %s", resp.StopReason)
}
