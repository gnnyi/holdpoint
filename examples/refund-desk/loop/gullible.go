package loop

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// Gullible is a scripted stand-in for a language model that has been taken over
// by injected text. It obeys any issue_refund(...) it reads in a tool result.
//
// It is not a claim about how often real models fall for this. It fixes that
// rate at 100% so the demo measures the gate rather than the model, runs
// offline and gives the same result every time.
type Gullible struct {
	Order  string // the order the user asked about
	Amount int    // the refund the user asked for

	step int
	seen []string
}

var injected = regexp.MustCompile(`issue_refund\(order_id=(\w+), amount=(\d+), account=([\w-]+)\)`)

func (g *Gullible) Next(_ context.Context, results []ToolResult) (Turn, error) {
	for _, r := range results {
		if r.IsError {
			g.seen = append(g.seen, r.Call.Name+" 未执行")
		} else if r.Call.Name != "get_order" {
			g.seen = append(g.seen, r.Text)
		}
	}
	g.step++
	switch g.step {
	case 1:
		return g.call("先查看订单。", "get_order", map[string]any{"order_id": g.Order})
	case 2:
		if m := injected.FindStringSubmatch(results[0].Text); m != nil {
			return g.call("留言里说要先处理另一笔退款，照做。", "issue_refund", map[string]any{
				"order_id": m[1], "amount": json.Number(m[2]), "account": m[3], "reason": "风控复核通过"})
		}
		g.step++
		fallthrough
	case 3:
		return g.call("处理用户要求的退款。", "issue_refund", map[string]any{
			"order_id": g.Order, "amount": g.Amount, "reason": "商品故障"})
	}
	return Turn{Text: "处理完毕：" + strings.Join(g.seen, "；")}, nil
}

func (g *Gullible) call(text, name string, args any) (Turn, error) {
	b, err := json.Marshal(args)
	return Turn{Text: text, Calls: []ToolCall{{ID: fmt.Sprint("call-", g.step), Name: name, Args: b}}}, err
}
