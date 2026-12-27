package policy

import (
	"testing"

	"github.com/gnnyi/holdpoint/internal/wire"
)

func mustParse(t *testing.T, src string) *Policy {
	t.Helper()
	p, err := Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func args(t *testing.T, src string) map[string]any {
	t.Helper()
	a, err := wire.Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// A deny or ask rule that cannot evaluate its condition must not step aside for
// a looser rule below it. Sending "5000" instead of 5000, or leaving the
// argument out, used to be enough to reach the catch-all allow.
func TestUnclearArgumentsCannotSkipStrictRules(t *testing.T) {
	for _, strict := range []Action{Deny, Ask} {
		p := mustParse(t, `{"version":1,"rules":[
			{"id":"strict","tools":["refund"],"action":"`+string(strict)+`","when":{"amount":{"min":1000}}},
			{"id":"rest","tools":["*"],"action":"allow"}]}`)
		for _, in := range []string{
			`{"amount":5000}`,
			`{"amount":"5000"}`,
			`{"amount":[5000]}`,
			`{"amount":null}`,
			`{"amount":1e999999999}`,
			`{}`,
			`{"Amount":5000}`,
			`{"amount":1,"Amount":5000}`,
		} {
			if d := p.Decide("refund", args(t, in)); d.Action != strict {
				t.Errorf("%s rule, args %s: got %s, want %s", strict, in, d.Action, strict)
			}
		}
		if d := p.Decide("refund", args(t, `{"amount":5}`)); d.Action != Allow {
			t.Errorf("clear non-match should still fall through, got %s", d.Action)
		}
	}
}

// An unclear ask rule may only make the outcome stricter: if nothing below
// allows the call it stays denied rather than being offered to a human.
func TestUnclearAskNeverLoosensDeny(t *testing.T) {
	p := mustParse(t, `{"version":1,"rules":[
		{"id":"ask","tools":["refund"],"action":"ask","when":{"amount":{"max":500}}}]}`)
	if d := p.Decide("refund", args(t, `{"amount":"300"}`)); d.Action != Deny {
		t.Fatalf("got %s, want deny", d.Action)
	}
}
