package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/anthropics/anthropic-sdk-go/v2/option"

	"github.com/gnnyi/holdpoint/examples/refund-desk/loop"
	"github.com/gnnyi/holdpoint/internal/wire"
)

// The API is faked here: this checks how requests are built and answers are
// read. It says nothing about how a real model behaves.
func fake(t *testing.T, answers ...string) (*claude, *[]map[string]any) {
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		json.Unmarshal(raw, &body)
		bodies = append(bodies, body)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, answers[len(bodies)-1])
	}))
	t.Cleanup(srv.Close)
	def, _ := wire.Parse([]byte(`{"name":"get_order","description":"d","inputSchema":{"type":"object","properties":{"order_id":{"type":"string"}},"required":["order_id"]}}`))
	m, err := newClaude("claude-opus-5-6", "hi", []wire.Object{def}, option.WithBaseURL(srv.URL), option.WithAPIKey("test"))
	if err != nil {
		t.Fatal(err)
	}
	return m, &bodies
}

func answer(stop, content string) string {
	return `{"id":"m","type":"message","role":"assistant","model":"claude-opus-5-6","stop_reason":"` + stop +
		`","content":[` + content + `],"usage":{"input_tokens":1,"output_tokens":1}}`
}

const use = `{"type":"thinking","thinking":"","signature":"sig"},{"type":"tool_use","id":"t1","name":"get_order","input":{"order_id":"1003"}}`

func TestToolRoundTrip(t *testing.T) {
	m, bodies := fake(t, answer("tool_use", use), answer("end_turn", `{"type":"text","text":"好了"}`))
	turn, err := m.Next(context.Background(), nil)
	if err != nil || len(turn.Calls) != 1 || string(turn.Calls[0].Args) != `{"order_id":"1003"}` {
		t.Fatalf("%+v %v", turn, err)
	}
	turn, err = m.Next(context.Background(), []loop.ToolResult{{Call: turn.Calls[0], Text: "denied", IsError: true}})
	if err != nil || turn.Text != "好了" || len(turn.Calls) != 0 {
		t.Fatalf("%+v %v", turn, err)
	}
	b, _ := json.Marshal((*bodies)[1]["messages"])
	for _, want := range []string{`"signature":"sig"`, `"tool_use_id":"t1"`, `"is_error":true`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("second request lacks %s: %s", want, b)
		}
	}
	if (*bodies)[0]["fallbacks"] != "default" {
		t.Errorf("fallbacks = %v", (*bodies)[0]["fallbacks"])
	}
}

func TestCutOffAnswerRunsNothing(t *testing.T) {
	for _, stop := range []string{"max_tokens", "refusal"} {
		m, _ := fake(t, answer(stop, use))
		if turn, err := m.Next(context.Background(), nil); err == nil || len(turn.Calls) != 0 {
			t.Errorf("%s: %+v", stop, turn)
		}
	}
}
