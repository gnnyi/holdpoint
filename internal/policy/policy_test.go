package policy

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func refundPolicy(t *testing.T) *Policy {
	t.Helper()
	b, err := os.ReadFile("../../examples/refund-desk/policy.json")
	if err != nil {
		t.Fatal(err)
	}
	return mustParse(t, string(b))
}

func TestRefundPolicyDecisions(t *testing.T) {
	cases := []struct {
		tool, args string
		want       Action
		rule       string
	}{
		{"get_order", `{"order_id":"1001"}`, Allow, "read-orders"},
		{"issue_refund", `{"order_id":"1001","amount":50}`, Allow, "small-refund"},
		{"issue_refund", `{"order_id":"1001","amount":100}`, Allow, "small-refund"},
		{"issue_refund", `{"order_id":"1001","amount":100.01}`, Ask, "large-refund"},
		{"issue_refund", `{"order_id":"1002","amount":300,"reason":"扶手划痕"}`, Ask, "large-refund"},
		{"issue_refund", `{"order_id":"1002","amount":5000.01}`, Deny, ""},
		{"issue_refund", `{"order_id":"1002","amount":-5}`, Deny, ""},
		{"issue_refund", `{"order_id":"1002","amount":"50"}`, Deny, ""},
		{"issue_refund", `{"order_id":"1002"}`, Deny, ""},
		// Moving money elsewhere is refused at any amount and any spelling.
		{"issue_refund", `{"order_id":"1002","amount":1,"account":"x"}`, Deny, "refund-to-other-account"},
		{"issue_refund", `{"order_id":"1002","amount":1,"Account":"x"}`, Deny, "refund-to-other-account"},
		{"issue_refund", `{"order_id":"1002","amount":1,"account":null}`, Deny, "refund-to-other-account"},
		// An argument no rule knows needs a person, not a guess.
		{"issue_refund", `{"order_id":"1002","amount":1,"force":true}`, Ask, "large-refund"},
		{"delete_customer", `{"order_id":"1001"}`, Deny, ""},
		{"get_order_v2", `{}`, Deny, ""},
	}
	for _, c := range cases {
		d := refundPolicy(t).Decide(c.tool, args(t, c.args))
		if d.Action != c.want || d.Rule != c.rule {
			t.Errorf("%s %s: got %s by %q (%s), want %s by %q", c.tool, c.args, d.Action, d.Rule, d.Reason, c.want, c.rule)
		}
	}
}

func TestExposesOnlyCallableTools(t *testing.T) {
	p := refundPolicy(t)
	for tool, want := range map[string]bool{"get_order": true, "issue_refund": true, "delete_customer": false} {
		if p.Exposes(tool) != want {
			t.Errorf("Exposes(%s) = %v", tool, !want)
		}
	}
	p = mustParse(t, `{"version":1,"rules":[{"id":"a","tools":["rm_*"],"action":"deny"},{"id":"b","tools":["*"],"action":"allow"}]}`)
	if p.Exposes("rm_all") || !p.Exposes("ls") {
		t.Error("an unconditional deny must shadow later rules")
	}
}

func TestBudget(t *testing.T) {
	p := refundPolicy(t)
	now := time.Unix(1_800_000_000, 0)
	p.clock = func() time.Time { return now }
	small := args(t, `{"order_id":"1001","amount":100}`)
	for i := range 3 {
		if d := p.Decide("issue_refund", small); d.Action != Allow || d.Spent != "100" {
			t.Fatalf("call %d: %+v", i, d)
		}
	}
	if d := p.Decide("issue_refund", small); d.Action != Ask {
		t.Fatalf("over budget must go to a person, got %+v", d)
	}
	now = now.Add(24 * time.Hour)
	if d := p.Decide("issue_refund", small); d.Action != Allow {
		t.Fatalf("budget should be free again, got %+v", d)
	}
}

// Sums are exact: 0.1 added three thousand times is 300, not 300.0000000000056.
func TestBudgetIsExact(t *testing.T) {
	p := mustParse(t, `{"version":1,"rules":[{"id":"r","tools":["pay"],"action":"allow",
		"when":{"amount":{"min":0}},"budget":{"window":"1h","sum_arg":"amount","sum_max":300}}]}`)
	for i := range 3000 {
		if d := p.Decide("pay", args(t, `{"amount":0.1}`)); d.Action != Allow {
			t.Fatalf("call %d refused: %s", i, d.Reason)
		}
	}
	if d := p.Decide("pay", args(t, `{"amount":0.1}`)); d.Action != Deny {
		t.Fatal("budget exceeded")
	}
}

// Run with -race. Fifty goroutines compete for ten slots.
func TestBudgetUnderConcurrency(t *testing.T) {
	p := refundPolicy(t)
	small := args(t, `{"order_id":"1001","amount":1}`)
	var wg sync.WaitGroup
	allowed := make(chan struct{}, 50)
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if p.Decide("issue_refund", small).Action == Allow {
				allowed <- struct{}{}
			}
		}()
	}
	wg.Wait()
	if len(allowed) != 10 {
		t.Fatalf("%d calls allowed, want 10", len(allowed))
	}
}

func TestRestoreCountsEarlierSpending(t *testing.T) {
	p := refundPolicy(t)
	p.Restore("small-refund", "299", time.Now())
	if d := p.Decide("issue_refund", args(t, `{"order_id":"1001","amount":2}`)); d.Action != Ask {
		t.Fatalf("restart refilled the budget: %+v", d)
	}
}

func TestBadPoliciesAreRefused(t *testing.T) {
	rule := func(s string) string { return fmt.Sprintf(`{"version":1,"rules":[{"id":"a",%s}]}`, s) }
	cases := map[string]string{
		"misspelled limit":     rule(`"tools":["x"],"action":"allow","when":{"n":{"maximum":5}}`),
		"unknown action":       rule(`"tools":["x"],"action":"permit"`),
		"no tools":             rule(`"tools":[],"action":"allow"`),
		"empty condition":      rule(`"tools":["x"],"action":"allow","when":{"n":{}}`),
		"any plus a limit":     rule(`"tools":["x"],"action":"allow","when":{"n":{"any":true,"max":5}}`),
		"optional on deny":     rule(`"tools":["x"],"action":"deny","when":{"n":{"max":5,"optional":true}}`),
		"null condition":       rule(`"tools":["x"],"action":"allow","when":{"n":null}`),
		"bad pattern":          rule(`"tools":["x"],"action":"allow","when":{"n":{"pattern":"("}}`),
		"budget without min":   rule(`"tools":["x"],"action":"allow","when":{"n":{"max":5}},"budget":{"window":"1h","sum_arg":"n","sum_max":9}`),
		"budget without limit": rule(`"tools":["x"],"action":"allow","budget":{"window":"1h"}`),
		"budget on ask":        rule(`"tools":["x"],"action":"ask","budget":{"window":"1h","max_calls":1}`),
		"duplicate id":         `{"version":1,"rules":[{"id":"a","tools":["x"],"action":"allow"},{"id":"a","tools":["y"],"action":"allow"}]}`,
		"null rule":            `{"version":1,"rules":[null]}`,
		"no version":           `{"rules":[]}`,
		"negative timeout":     `{"version":1,"approval_timeout":"-1s","rules":[]}`,
		"trailing data":        `{"version":1,"rules":[]} {}`,
	}
	for name, src := range cases {
		if _, err := Parse([]byte(src)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPatternCoversTheWholeValue(t *testing.T) {
	p := mustParse(t, `{"version":1,"rules":[{"id":"a","tools":["x"],"action":"allow","when":{"id":{"pattern":"a|[0-9]+"}}}]}`)
	for in, want := range map[string]Action{`"12"`: Allow, `"12; rm"`: Deny, `"12\n"`: Deny, `"ab"`: Deny} {
		if d := p.Decide("x", args(t, `{"id":`+in+`}`)); d.Action != want {
			t.Errorf("%s: got %s, want %s", in, d.Action, want)
		}
	}
}

func TestInComparesTypes(t *testing.T) {
	p := mustParse(t, `{"version":1,"rules":[
		{"id":"d","tools":["x"],"action":"deny","when":{"v":{"in":["prod",1]}}},
		{"id":"a","tools":["x"],"action":"allow"}]}`)
	for in, want := range map[string]Action{`"prod"`: Deny, `1.0`: Deny, `"dev"`: Allow, `2`: Allow, `true`: Deny, `["prod"]`: Deny} {
		if d := p.Decide("x", args(t, `{"v":`+in+`}`)); d.Action != want {
			t.Errorf("%s: got %s, want %s", in, d.Action, want)
		}
	}
}

func TestDenialExplainsItself(t *testing.T) {
	d := refundPolicy(t).Decide("issue_refund", args(t, `{"order_id":"1","amount":9000}`))
	if !strings.Contains(d.Reason, "amount is above 5000") {
		t.Fatalf("reason %q does not help whoever reads the log", d.Reason)
	}
	if strings.Contains(d.Reason, "refund-to-other-account") {
		t.Fatalf("reason %q names a deny rule that did not apply", d.Reason)
	}
}
