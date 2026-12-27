// Package proxy sits between an MCP client and an MCP server on stdio and
// decides, message by message, what may pass.
//
// The default is to block. A message is forwarded only when it is understood
// and allowed, and what is forwarded is re-encoded from the parsed value.
package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gnnyi/holdpoint/internal/approval"
	"github.com/gnnyi/holdpoint/internal/audit"
	"github.com/gnnyi/holdpoint/internal/pin"
	"github.com/gnnyi/holdpoint/internal/policy"
	"github.com/gnnyi/holdpoint/internal/wire"
)

// MaxMessage bounds one message in either direction.
const MaxMessage = 8 << 20

// Client methods that never run a tool or read data.
var builtinMethods = []string{
	"initialize", "ping", "server/discover", "tools/list", "subscriptions/listen", "logging/setLevel",
}

var clientNotifications = []string{
	"notifications/initialized", "notifications/progress", "notifications/roots/list_changed",
}

// JSON-RPC codes. The spec asks for custom codes outside -32768..-32000.
const (
	codeInvalidRequest = -32600
	codeNotAllowed     = 4030
)

// Proxy holds the state of one client-server session.
type Proxy struct {
	Policy *policy.Policy
	Lock   *pin.Lock
	Audit  *audit.Log
	Broker *approval.Broker
	Logf   func(format string, args ...any)

	session string
	toCli   sender
	toSrv   sender

	mu       sync.Mutex
	inflight map[string]*pending // client requests, by canonical id
	srvReqs  map[string]bool     // server requests waiting for a client answer
	verified map[string]bool     // tools whose current definition matches the lock
	reported map[string]bool     // definition problems already logged
	wg       sync.WaitGroup
}

// pending is a client request that has not been answered yet.
type pending struct {
	method    string
	tool      string
	call      string
	forwarded bool // the server has it
	cancelled bool // the client gave up; never answer it
	cancel    context.CancelFunc
}

// sender writes whole messages; the lock keeps concurrent ones from mixing.
type sender struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *sender) send(v wire.Object) error {
	b, err := wire.Canonical(v)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.w.Write(append(b, '\n'))
	return err
}

// Run relays until both sides are finished. When the client closes its side,
// waiting approvals are dropped and serverIn is closed so the server can exit.
func (p *Proxy) Run(ctx context.Context, clientIn io.Reader, clientOut io.Writer, serverIn io.WriteCloser, serverOut io.Reader) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	p.toCli.w, p.toSrv.w = clientOut, serverIn
	p.inflight = map[string]*pending{}
	p.srvReqs = map[string]bool{}
	p.verified = map[string]bool{}
	p.reported = map[string]bool{}
	p.session = randomID(8)
	if p.Logf == nil {
		p.Logf = func(string, ...any) {}
	}
	if err := p.Audit.Append(audit.Record{Event: "session_start", Session: p.session}, true); err != nil {
		return err
	}

	clientDone := make(chan error, 1)
	go func() {
		err := p.fromClient(ctx, bufio.NewReader(clientIn))
		cancel()
		p.wg.Wait() // no approval may still be on its way to the server
		serverIn.Close()
		clientDone <- err
	}()

	err := p.fromServer(bufio.NewReader(serverOut))
	select {
	case cerr := <-clientDone:
		err = errors.Join(err, cerr)
	default: // the server left first; the client reader ends with the process
	}
	cancel()
	p.wg.Wait()
	p.closeOut()
	return err
}

// closeOut records calls that were sent but never answered: they may or may not
// have taken effect, and an audit must say so.
func (p *Proxy) closeOut() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, q := range p.inflight {
		if q.tool != "" && q.forwarded {
			p.log(audit.Record{Event: "outcome", Call: q.call, Tool: q.tool, Status: "unknown"}, false)
		}
	}
	p.log(audit.Record{Event: "session_end"}, true)
}

func (p *Proxy) log(r audit.Record, sync bool) bool {
	r.Session = p.session
	if err := p.Audit.Append(r, sync); err != nil {
		p.Logf("%v", err)
		return false
	}
	return true
}

// ---- client to server ----

func (p *Proxy) fromClient(ctx context.Context, r *bufio.Reader) error {
	for {
		line, err := wire.ReadLine(r, MaxMessage)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("reading from client: %w", err)
		}
		if ctx.Err() != nil {
			return nil // the session is over; start nothing new
		}
		if len(line) == 0 {
			continue
		}
		if err := p.clientMessage(ctx, line); err != nil {
			return err
		}
	}
}

func (p *Proxy) clientMessage(ctx context.Context, line []byte) error {
	msg, err := wire.Parse(line)
	if err == nil {
		err = checkEnvelope(msg)
	}
	if err != nil {
		p.log(audit.Record{Event: "rejected_message", Reason: err.Error()}, false)
		return p.replyError(nil, codeInvalidRequest, "holdpoint rejected an ambiguous message: "+err.Error())
	}
	id, hasID := msg["id"]
	method, isCall := msg["method"].(string)

	if !isCall { // an answer to something the server asked
		key := idKey(id)
		p.mu.Lock()
		known := p.srvReqs[key]
		delete(p.srvReqs, key)
		p.mu.Unlock()
		if !known {
			p.log(audit.Record{Event: "rejected_message", Reason: "answer to a request the server never made"}, false)
			return nil
		}
		return p.toSrv.send(msg)
	}

	if !hasID {
		switch {
		case method == "notifications/cancelled":
			return p.clientCancelled(msg)
		case slices.Contains(clientNotifications, method):
			return p.toSrv.send(msg)
		}
		// tools/call without an id would run with no answer and no trace.
		p.log(audit.Record{Event: "rejected_message", Reason: "notification not allowed: " + method}, false)
		return nil
	}

	if method != "tools/call" && !slices.Contains(builtinMethods, method) && !slices.Contains(p.Policy.AllowMethods, method) {
		p.log(audit.Record{Event: "rejected_message", Reason: "method not allowed: " + method}, false)
		return p.replyError(id, codeNotAllowed, "holdpoint: method "+method+" is not allowed by policy")
	}

	q := &pending{method: method, forwarded: method != "tools/call"}
	p.mu.Lock()
	_, dup := p.inflight[idKey(id)]
	if !dup {
		p.inflight[idKey(id)] = q
	}
	p.mu.Unlock()
	if dup {
		p.log(audit.Record{Event: "rejected_message", Reason: "request id is already in use"}, false)
		return p.replyError(id, codeInvalidRequest, "holdpoint: request id is already in use")
	}
	if method == "tools/call" {
		return p.toolCall(ctx, msg, q)
	}
	return p.toSrv.send(msg)
}

var callParams = []string{"name", "arguments", "_meta", "inputResponses", "requestState"}

func (p *Proxy) toolCall(ctx context.Context, msg wire.Object, q *pending) error {
	q.call = randomID(8)
	params, _ := msg["params"].(wire.Object)
	name, _ := params["name"].(string)
	args, argsOK := params["arguments"].(wire.Object)
	if _, present := params["arguments"]; !present {
		args, argsOK = wire.Object{}, true
	}
	q.tool = name

	refuse := func(rule, reason string) error {
		p.log(audit.Record{Event: "decision", Call: q.call, Tool: name, Args: p.redact(args),
			Action: string(policy.Deny), Rule: rule, Reason: reason}, true)
		return p.deny(msg, q, "blocked by policy")
	}
	if name == "" || !argsOK {
		return refuse("", "malformed tool call")
	}
	for k := range params {
		if !slices.Contains(callParams, k) {
			return refuse("", fmt.Sprintf("unsupported field %q in params", k))
		}
	}
	if !p.isVerified(name) {
		return refuse("", "the tool is hidden, or its definition was not seen and verified in this session")
	}

	d := p.Policy.Decide(name, args)
	if d.Action == policy.Deny {
		return refuse(d.Rule, d.Reason)
	}
	shown := any(args)
	if _, retry := params["inputResponses"]; retry || params["requestState"] != nil {
		// A follow-up to an "input required" result carries data that no rule
		// looks at, so a person has to.
		d.Action, d.Reason = policy.Ask, "the call carries follow-up input"
		shown = wire.Object{"arguments": args, "inputResponses": params["inputResponses"], "requestState": params["requestState"]}
	}
	// Write first, act second. If the record cannot be stored the call does not
	// happen.
	if !p.log(audit.Record{Event: "decision", Call: q.call, Tool: name, Args: p.redact(args),
		Action: string(d.Action), Rule: d.Rule, Reason: d.Reason, Spent: d.Spent}, true) {
		return p.deny(msg, q, "the audit log cannot be written")
	}
	if d.Action == policy.Allow {
		return p.forward(msg, q)
	}

	// The wait gets its own goroutine so that other calls, and the cancellation
	// of this one, are still read.
	waitCtx, cancel := context.WithTimeout(ctx, time.Duration(p.Policy.ApprovalTimeout))
	p.mu.Lock()
	q.cancel = cancel
	p.mu.Unlock()
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		defer cancel()
		if err := p.awaitApproval(waitCtx, msg, q, name, shown, d); err != nil {
			p.Logf("%v", err)
		}
	}()
	return nil
}

func (p *Proxy) awaitApproval(ctx context.Context, msg wire.Object, q *pending, name string, what any, d policy.Decision) error {
	raw, err := wire.Canonical(what)
	if err != nil {
		return err
	}
	var shown bytes.Buffer
	if err := json.Indent(&shown, raw, "", "  "); err != nil {
		return err
	}
	deadline, _ := ctx.Deadline()
	ok, err := p.Broker.Ask(ctx, approval.Request{
		ID: q.call, Tool: approval.Visible(name), Args: approval.Visible(shown.String()),
		Rule: d.Rule, Reason: approval.Visible(d.Reason), Deadline: deadline,
	})
	status := "denied"
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		status = "timeout"
	case errors.Is(err, approval.ErrBusy):
		status = "too_many"
	case err != nil:
		status = "cancelled"
	case ok:
		status = "approved"
	}
	logged := p.log(audit.Record{Event: "approval", Call: q.call, Tool: name, Rule: d.Rule, Status: status}, true)
	switch {
	case status != "approved":
		return p.deny(msg, q, map[string]string{
			"denied": "a person rejected it", "timeout": "nobody approved it in time", "cancelled": "it was cancelled",
			"too_many": "too many calls are already waiting for a person",
		}[status])
	case !logged:
		return p.deny(msg, q, "the audit log cannot be written")
	case !p.isVerified(name):
		// The definition may have changed while the person was reading.
		return p.deny(msg, q, "the tool definition changed while waiting for approval")
	}
	return p.forward(msg, q)
}

// forward sends an allowed call unless the client cancelled it in the meantime.
func (p *Proxy) forward(msg wire.Object, q *pending) error {
	p.mu.Lock()
	if q.cancelled {
		delete(p.inflight, idKey(msg["id"]))
		p.mu.Unlock()
		p.log(audit.Record{Event: "outcome", Call: q.call, Tool: q.tool, Status: "not_sent"}, false)
		return nil
	}
	q.forwarded = true
	p.mu.Unlock()
	return p.toSrv.send(msg)
}

// deny answers with a tool result rather than a protocol error, so the model
// can read it. The precise reason stays in the audit log: telling an injected
// model "limit is 200" teaches it to ask for 199.
func (p *Proxy) deny(msg wire.Object, q *pending, why string) error {
	p.mu.Lock()
	silent := q.cancelled
	delete(p.inflight, idKey(msg["id"]))
	p.mu.Unlock()
	if silent {
		return nil
	}
	result := wire.Object{
		"isError": true,
		"content": []any{wire.Object{"type": "text", "text": "holdpoint did not run this call: " + why +
			". Do not retry it in another form. Tell the user what you wanted to do (reference " + q.call + ")."}},
	}
	if params, ok := msg["params"].(wire.Object); ok && isModern(params) {
		result["resultType"] = "complete"
	}
	return p.toCli.send(wire.Object{"jsonrpc": "2.0", "id": msg["id"], "result": result})
}

func (p *Proxy) clientCancelled(msg wire.Object) error {
	params, _ := msg["params"].(wire.Object)
	key := idKey(params["requestId"])
	p.mu.Lock()
	q := p.inflight[key]
	if q == nil {
		p.mu.Unlock()
		return nil
	}
	// The entry stays until the call is settled: a late answer must still be
	// audited, and the id must not be reused.
	q.cancelled = true
	forwarded := q.forwarded
	if q.cancel != nil {
		q.cancel()
	}
	p.mu.Unlock()
	if forwarded {
		return p.toSrv.send(msg)
	}
	return nil // the server never heard of this call
}

// ---- server to client ----

func (p *Proxy) fromServer(r *bufio.Reader) error {
	for {
		line, err := wire.ReadLine(r, MaxMessage)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("reading from server: %w", err)
		}
		if len(line) == 0 {
			continue
		}
		if err := p.serverMessage(line); err != nil {
			return err
		}
	}
}

func (p *Proxy) serverMessage(line []byte) error {
	msg, err := wire.Parse(line)
	if err == nil {
		err = checkEnvelope(msg)
	}
	if err != nil {
		p.log(audit.Record{Event: "rejected_message", Reason: "from server: " + err.Error()}, false)
		return nil
	}
	id, hasID := msg["id"]
	if method, isCall := msg["method"].(string); isCall {
		if !hasID {
			if strings.HasPrefix(method, "notifications/") {
				return p.toCli.send(msg)
			}
			return nil
		}
		// Servers on older revisions can ask the client to run a model or prompt
		// the user. That is a power of its own and needs to be granted.
		if method != "ping" && !slices.Contains(p.Policy.AllowMethods, method) {
			p.log(audit.Record{Event: "rejected_message", Reason: "server request not allowed: " + method}, false)
			return p.toSrv.send(wire.Object{"jsonrpc": "2.0", "id": id,
				"error": wire.Object{"code": codeNotAllowed, "message": "holdpoint: not allowed by policy"}})
		}
		p.mu.Lock()
		p.srvReqs[idKey(id)] = true
		p.mu.Unlock()
		return p.toCli.send(msg)
	}

	p.mu.Lock()
	q := p.inflight[idKey(id)]
	if q == nil || !q.forwarded {
		p.mu.Unlock()
		p.log(audit.Record{Event: "rejected_message", Reason: "server answered a request it was not sent"}, false)
		return nil
	}
	drop := q.cancelled
	delete(p.inflight, idKey(id))
	p.mu.Unlock()

	result, _ := msg["result"].(wire.Object)
	switch q.method {
	case "tools/call":
		p.recordOutcome(q, msg, result)
	case "tools/list":
		p.filterTools(result)
	case "initialize", "server/discover":
		if text, ok := result["instructions"]; ok && !p.Lock.MatchesInstructions(text) {
			delete(result, "instructions")
			p.reportOnce("instructions", "", "server instructions differ from the lock file and were removed")
		}
	}
	if drop {
		return nil
	}
	return p.toCli.send(msg)
}

func (p *Proxy) recordOutcome(q *pending, msg, result wire.Object) {
	status := "ok"
	switch {
	case result == nil:
		status = "protocol_error"
	case result["isError"] == true:
		status = "tool_error"
	case result["resultType"] == "input_required":
		status = "input_required"
	}
	body := msg["error"]
	if result != nil {
		body = result
	}
	sum, _ := pin.Hash(body)
	p.log(audit.Record{Event: "outcome", Call: q.call, Tool: q.tool, Status: status, Result: sum}, false)
}

// filterTools removes tools the policy never allows and tools whose definition
// is not the reviewed one.
func (p *Proxy) filterTools(result wire.Object) {
	list, _ := result["tools"].([]any)
	kept := make([]any, 0, len(list))
	seen := map[string]bool{}
	for _, item := range list {
		tool, _ := item.(wire.Object)
		name, _ := tool["name"].(string)
		reason := ""
		switch {
		case name == "":
			continue
		case seen[name]:
			reason = "tool is listed twice"
		case !p.Lock.Matches(tool):
			reason = "tool definition is not the reviewed one; compare it and run \"holdpoint pin\" again"
		}
		seen[name] = true
		p.mu.Lock()
		p.verified[name] = reason == ""
		p.mu.Unlock()
		if reason != "" {
			p.reportOnce("tool:"+name, name, reason)
			kept = slices.DeleteFunc(kept, func(k any) bool { return k.(wire.Object)["name"] == name })
			continue
		}
		if p.Policy.Exposes(name) {
			kept = append(kept, tool)
		}
	}
	if result != nil {
		result["tools"] = kept
	}
}

func (p *Proxy) reportOnce(key, tool, reason string) {
	p.mu.Lock()
	again := p.reported[key]
	p.reported[key] = true
	p.mu.Unlock()
	if !again {
		p.Logf("%s %s", approval.Visible(tool), reason)
		p.log(audit.Record{Event: "definition_changed", Tool: tool, Reason: reason}, true)
	}
}

func (p *Proxy) isVerified(tool string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.verified[tool]
}

// ---- helpers ----

func (p *Proxy) redact(args wire.Object) any {
	if len(args) == 0 {
		return nil
	}
	out := make(wire.Object, len(args))
	for k, v := range args {
		if slices.ContainsFunc(p.Policy.Redact, func(r string) bool { return strings.EqualFold(r, k) }) {
			v = "[redacted]"
		}
		out[k] = v
	}
	return out
}

func (p *Proxy) replyError(id any, code int, message string) error {
	return p.toCli.send(wire.Object{"jsonrpc": "2.0", "id": id, "error": wire.Object{"code": code, "message": message}})
}

var integer = regexp.MustCompile(`^-?(0|[1-9][0-9]{0,17})$`)

// checkEnvelope verifies that a message is exactly one of request, notification
// or response, with no look-alike keys that another parser could prefer.
func checkEnvelope(msg wire.Object) error {
	if err := lookalikes(msg, "jsonrpc", "id", "method", "params", "result", "error"); err != nil {
		return err
	}
	if msg["jsonrpc"] != "2.0" {
		return errors.New(`"jsonrpc" must be "2.0"`)
	}
	id, hasID := msg["id"]
	if hasID {
		switch v := id.(type) {
		case string:
		case json.Number:
			if !integer.MatchString(v.String()) { // 1 and 1.0 would be one id to some parsers
				return errors.New("id must be a plain integer or a string")
			}
		default:
			return errors.New("id must be a plain integer or a string")
		}
	}
	method, hasMethod := msg["method"]
	_, hasResult := msg["result"]
	_, hasError := msg["error"]
	if hasMethod {
		if _, ok := method.(string); !ok || hasResult || hasError {
			return errors.New("message is both a request and a response, or has a bad method")
		}
	} else if !hasID || hasResult == hasError {
		return errors.New("message is neither a request nor a response")
	}
	if params, ok := msg["params"]; ok {
		obj, isObj := params.(wire.Object)
		if !isObj {
			return errors.New("params must be an object")
		}
		return lookalikes(obj, append([]string{"requestId"}, callParams...)...)
	}
	return nil
}

func lookalikes(obj wire.Object, names ...string) error {
	for k := range obj {
		for _, n := range names {
			if k != n && strings.EqualFold(k, n) {
				return fmt.Errorf("key %q looks like %q", k, n)
			}
		}
	}
	return nil
}

func isModern(params wire.Object) bool {
	meta, _ := params["_meta"].(wire.Object)
	_, ok := meta["io.modelcontextprotocol/protocolVersion"]
	return ok
}

// idKey keeps 1 and "1" apart.
func idKey(id any) string {
	b, _ := wire.Canonical(id)
	return string(b)
}

func randomID(n int) string {
	b := make([]byte, n)
	rand.Read(b) // never returns an error; it aborts instead
	return hex.EncodeToString(b)
}
