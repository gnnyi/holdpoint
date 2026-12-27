// Package policy decides what happens to a tool call: allow, ask or deny.
//
// Rules are tried in order and the first match wins. Anything unmatched is
// denied.
//
// A condition has three outcomes, not two: it holds, it clearly does not hold,
// or it cannot be judged (the argument is missing, has the wrong type, or is
// shadowed by a look-alike such as "Amount"). What "cannot be judged" means
// depends on the rule, always in the strict direction:
//
//   - allow: the rule does not apply
//   - deny:  the rule applies
//   - ask:   evaluation continues, but a later allow is lowered to ask
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

type Action string

const (
	Allow Action = "allow"
	Ask   Action = "ask"
	Deny  Action = "deny"
)

// Policy is the whole policy file.
type Policy struct {
	Version int `json:"version"`
	// AllowMethods lists MCP methods to pass through besides the built-in
	// protocol methods and tool calls, e.g. "resources/read".
	AllowMethods []string `json:"allow_methods,omitempty"`
	// ApprovalTimeout is how long an "ask" call waits before it is denied.
	ApprovalTimeout Duration `json:"approval_timeout,omitempty"`
	// Redact lists argument names whose values are kept out of the audit log.
	Redact []string `json:"redact,omitempty"`
	Rules  []*Rule  `json:"rules"`

	mu    sync.Mutex // guards every rule's spend history
	clock func() time.Time
}

// Rule matches tool calls by name and arguments.
type Rule struct {
	ID     string           `json:"id"`
	Tools  []string         `json:"tools"` // exact names or globs such as "get_*"
	Action Action           `json:"action"`
	When   map[string]*Cond `json:"when,omitempty"`
	Budget *Budget          `json:"budget,omitempty"`
	Reason string           `json:"reason,omitempty"`

	history []spend
	total   big.Rat // sum of history
}

// Cond constrains one argument. Every field that is set must hold.
type Cond struct {
	// Any holds when the argument is present, whatever its value. It is the
	// only condition for which a missing argument is a clear "no".
	Any bool `json:"any,omitempty"`
	// Optional lets an allow rule match when the argument is absent.
	Optional bool `json:"optional,omitempty"`

	In      []any        `json:"in,omitempty"`
	Min     *json.Number `json:"min,omitempty"`
	Max     *json.Number `json:"max,omitempty"`
	Pattern string       `json:"pattern,omitempty"` // must match the full string
	MaxLen  int          `json:"max_len,omitempty"`

	re       *regexp.Regexp
	min, max *big.Rat
}

// Budget caps a rule across calls, so that many small calls cannot add up to
// one large one.
type Budget struct {
	Window   Duration     `json:"window"`
	MaxCalls int          `json:"max_calls,omitempty"`
	SumArg   string       `json:"sum_arg,omitempty"`
	SumMax   *json.Number `json:"sum_max,omitempty"`

	sumMax *big.Rat
}

type spend struct {
	at     time.Time
	amount *big.Rat
}

// Decision is the outcome for one call.
type Decision struct {
	Action Action
	Rule   string // empty when nothing matched
	Reason string
	// Spent is the amount charged to the rule's budget. It is recorded in the
	// audit log so budgets survive a restart.
	Spent string
}

// Duration reads "60s" style strings.
type Duration time.Duration

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.New(`duration must be a string such as "60s"`)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	if v <= 0 {
		return errors.New("duration must be positive")
	}
	*d = Duration(v)
	return nil
}

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

// Load reads and validates a policy file.
func Load(file string) (*Policy, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	p, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return p, nil
}

// Parse validates a policy. Unknown fields are errors: a misspelled "max" must
// not become a rule without a limit.
func Parse(b []byte) (*Policy, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	p := &Policy{clock: time.Now}
	if err := dec.Decode(p); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after policy")
	}
	if p.Version != 1 {
		return nil, fmt.Errorf("unsupported policy version %d (want 1)", p.Version)
	}
	if p.ApprovalTimeout == 0 {
		p.ApprovalTimeout = Duration(2 * time.Minute)
	}
	seen := map[string]bool{}
	for i, r := range p.Rules {
		if r == nil {
			return nil, fmt.Errorf("rule %d is null", i)
		}
		if r.ID == "" || seen[r.ID] {
			return nil, fmt.Errorf("rule %d: id must be present and unique", i)
		}
		seen[r.ID] = true
		if err := r.compile(); err != nil {
			return nil, fmt.Errorf("rule %q: %w", r.ID, err)
		}
	}
	return p, nil
}

func (r *Rule) compile() error {
	if !slices.Contains([]Action{Allow, Ask, Deny}, r.Action) {
		return fmt.Errorf("unknown action %q", r.Action)
	}
	if len(r.Tools) == 0 {
		return errors.New("tools must not be empty")
	}
	for _, g := range r.Tools {
		if _, err := path.Match(g, "x"); err != nil {
			return fmt.Errorf("bad tool pattern %q", g)
		}
	}
	for arg, c := range r.When {
		if c == nil {
			return fmt.Errorf("condition on %q is null", arg)
		}
		if err := c.compile(); err != nil {
			return fmt.Errorf("condition on %q: %w", arg, err)
		}
		if c.Optional && r.Action != Allow {
			return fmt.Errorf("condition on %q: optional only makes sense on an allow rule", arg)
		}
	}
	if b := r.Budget; b != nil {
		if r.Action != Allow {
			return errors.New("budget only makes sense on an allow rule")
		}
		if b.Window == 0 {
			return errors.New("budget needs a window")
		}
		if (b.SumArg == "") != (b.SumMax == nil) {
			return errors.New("sum_arg and sum_max must be set together")
		}
		if b.MaxCalls <= 0 && b.SumMax == nil {
			return errors.New("budget needs max_calls or sum_max")
		}
		if b.SumMax != nil {
			// A negative amount would refill the budget, so the rule itself
			// has to exclude it.
			c := r.When[b.SumArg]
			if c == nil || c.min == nil || c.min.Sign() < 0 || c.Optional {
				return fmt.Errorf("sum_arg %q needs a required condition with min >= 0", b.SumArg)
			}
			var ok bool
			if b.sumMax, ok = parseNumber(*b.SumMax); !ok {
				return errors.New("bad sum_max")
			}
		}
	}
	return nil
}

func (c *Cond) compile() error {
	limited := len(c.In) > 0 || c.Min != nil || c.Max != nil || c.Pattern != "" || c.MaxLen != 0
	if c.Any == limited {
		return errors.New(`set either "any": true or at least one limit, not both`)
	}
	var ok bool
	if c.Min != nil {
		if c.min, ok = parseNumber(*c.Min); !ok {
			return errors.New("bad min")
		}
	}
	if c.Max != nil {
		if c.max, ok = parseNumber(*c.Max); !ok {
			return errors.New("bad max")
		}
	}
	if c.Pattern != "" {
		re, err := regexp.Compile(`\A(?:` + c.Pattern + `)\z`)
		if err != nil {
			return err
		}
		c.re = re
	}
	return nil
}

// Exposes reports whether any call to this tool could succeed. Tools that can
// only be denied are hidden from the model.
func (p *Policy) Exposes(tool string) bool {
	for _, r := range p.Rules {
		if !r.matchesTool(tool) {
			continue
		}
		if r.Action != Deny {
			return true
		}
		if len(r.When) == 0 {
			return false // an unconditional deny shadows everything below it
		}
	}
	return false
}

// Decide evaluates one call. When an allow rule has a budget, the check and the
// charge happen under one lock; otherwise two concurrent calls could both see
// the last remaining slot.
func (p *Policy) Decide(tool string, args map[string]any) Decision {
	p.mu.Lock()
	defer p.mu.Unlock()
	var skipped []string
	var held *Decision // set once an ask rule could not be judged
	for _, r := range p.Rules {
		if !r.matchesTool(tool) {
			continue
		}
		m, why := r.match(args)
		if m == unclear && r.Action == Deny {
			return Decision{Action: Deny, Rule: r.ID, Reason: "cannot rule out a deny rule: " + why}
		}
		if m == unclear && r.Action == Ask && held == nil {
			held = &Decision{Action: Ask, Rule: r.ID, Reason: "cannot be judged automatically: " + why}
		}
		if m != yes {
			// A deny rule that does not apply explains nothing to the reader.
			if r.Action != Deny {
				skipped = append(skipped, r.ID+": "+why)
			}
			continue
		}
		if held != nil && r.Action != Deny {
			return *held // never charge a budget for a call a human must judge
		}
		d := Decision{Action: r.Action, Rule: r.ID, Reason: r.Reason}
		if r.Budget != nil {
			amount, why := r.charge(args, p.clock())
			if why != "" {
				skipped = append(skipped, r.ID+": "+why)
				continue
			}
			d.Spent = amount.RatString()
		}
		if d.Reason == "" {
			d.Reason = strings.Join(skipped, "; ")
		}
		return d
	}
	reason := "no rule allows this call"
	if len(skipped) > 0 {
		reason += " (" + strings.Join(skipped, "; ") + ")"
	}
	return Decision{Action: Deny, Reason: reason}
}

// Restore replays a charge from the audit log at startup.
func (p *Policy) Restore(rule, amount string, at time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, r := range p.Rules {
		if r.ID == rule && r.Budget != nil {
			v, ok := new(big.Rat).SetString(amount)
			if !ok {
				v = new(big.Rat)
			}
			r.spend(v, at)
		}
	}
}

func (r *Rule) matchesTool(tool string) bool {
	return slices.ContainsFunc(r.Tools, func(g string) bool {
		ok, _ := path.Match(g, tool)
		return ok
	})
}

type verdict int

const (
	yes     verdict = iota // the condition holds
	no                     // it clearly does not
	unclear                // it cannot be judged
)

// match checks every condition and explains any result other than yes. One
// clear "no" settles the rule; otherwise a single unclear condition makes the
// whole rule unclear.
func (r *Rule) match(args map[string]any) (verdict, string) {
	names := make([]string, 0, len(r.When))
	for name := range r.When {
		names = append(names, name)
	}
	slices.Sort(names)

	var doubt string
	for _, name := range names {
		// A server written in Go matches JSON keys case-insensitively, so
		// "Amount" may override the "amount" checked here.
		for other := range args {
			if other != name && strings.EqualFold(other, name) {
				return unclear, fmt.Sprintf("argument %q looks like %q", other, name)
			}
		}
		v, present := args[name]
		if !present {
			switch c := r.When[name]; {
			case c.Optional:
			case c.Any:
				return no, name + " is missing"
			default:
				doubt = name + " is missing"
			}
			continue
		}
		switch m, why := r.When[name].match(v); m {
		case no:
			return no, name + " " + why
		case unclear:
			doubt = name + " " + why
		}
	}
	if doubt != "" {
		return unclear, doubt
	}
	// An allow rule that inspects arguments must account for all of them.
	// Otherwise refund{amount: 5, payout_account: "attacker"} would pass a rule
	// that only looks at the amount.
	if r.Action == Allow && len(r.When) > 0 {
		var extra []string
		for name := range args {
			if _, ok := r.When[name]; !ok {
				extra = append(extra, strconv.Quote(name))
			}
		}
		if len(extra) > 0 {
			slices.Sort(extra)
			return no, "unexpected argument " + strings.Join(extra, ", ")
		}
	}
	return yes, ""
}

func (c *Cond) match(v any) (verdict, string) {
	if c.min != nil || c.max != nil {
		n, isNum := v.(json.Number)
		if !isNum {
			return unclear, "is not a number" // "50" as a string is not 50
		}
		x, ok := parseNumber(n)
		if !ok {
			return unclear, "is not a usable number"
		}
		if c.min != nil && x.Cmp(c.min) < 0 {
			return no, "is below " + c.Min.String()
		}
		if c.max != nil && x.Cmp(c.max) > 0 {
			return no, "is above " + c.Max.String()
		}
	}
	if c.re != nil || c.MaxLen > 0 {
		s, isStr := v.(string)
		if !isStr {
			return unclear, "is not a string"
		}
		if c.MaxLen > 0 && utf8.RuneCountInString(s) > c.MaxLen {
			return no, fmt.Sprintf("is longer than %d", c.MaxLen)
		}
		if c.re != nil && !c.re.MatchString(s) {
			return no, "does not match the pattern"
		}
	}
	if len(c.In) > 0 {
		comparable := false
		for _, w := range c.In {
			same, ok := equal(w, v)
			if same {
				return yes, ""
			}
			comparable = comparable || ok
		}
		if !comparable {
			return unclear, "has a different type than the listed values"
		}
		return no, "is not in the list"
	}
	return yes, ""
}

// equal compares scalars. ok is false when the types differ or either side is
// not a usable scalar.
func equal(a, b any) (same, ok bool) {
	switch x := a.(type) {
	case json.Number:
		y, isNum := b.(json.Number)
		if !isNum {
			return false, false
		}
		rx, ok1 := parseNumber(x)
		ry, ok2 := parseNumber(y)
		return ok1 && ok2 && rx.Cmp(ry) == 0, ok1 && ok2
	case string:
		y, isStr := b.(string)
		return isStr && x == y, isStr
	case bool:
		y, isBool := b.(bool)
		return isBool && x == y, isBool
	case nil:
		return b == nil, b == nil
	}
	return false, false
}

func (r *Rule) charge(args map[string]any, now time.Time) (*big.Rat, string) {
	cutoff := now.Add(-time.Duration(r.Budget.Window))
	r.history = slices.DeleteFunc(r.history, func(s spend) bool {
		expired := !s.at.After(cutoff)
		if expired {
			r.total.Sub(&r.total, s.amount)
		}
		return expired
	})
	if n := r.Budget.MaxCalls; n > 0 && len(r.history) >= n {
		return nil, fmt.Sprintf("budget of %d calls is used up", n)
	}
	amount := new(big.Rat)
	if r.Budget.sumMax != nil {
		n, ok := args[r.Budget.SumArg].(json.Number)
		if !ok {
			return nil, r.Budget.SumArg + " is not a number"
		}
		if amount, ok = parseNumber(n); !ok {
			return nil, r.Budget.SumArg + " is not a usable number"
		}
		if new(big.Rat).Add(&r.total, amount).Cmp(r.Budget.sumMax) > 0 {
			return nil, "total would exceed the budget of " + r.Budget.SumMax.String()
		}
	}
	r.spend(amount, now)
	return amount, ""
}

func (r *Rule) spend(amount *big.Rat, at time.Time) {
	r.history = append(r.history, spend{at, amount})
	r.total.Add(&r.total, amount)
}

// parseNumber converts exactly, without float rounding. It refuses long
// literals and large exponents: expanding 1e999999999 would exhaust memory.
func parseNumber(n json.Number) (*big.Rat, bool) {
	s := n.String()
	if len(s) > 40 {
		return nil, false
	}
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		if exp, err := strconv.Atoi(s[i+1:]); err != nil || exp > 30 || exp < -30 {
			return nil, false
		}
	}
	return new(big.Rat).SetString(s)
}
