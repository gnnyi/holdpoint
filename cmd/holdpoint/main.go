// Command holdpoint is a gate for MCP tool calls: policy, human approval and a
// tamper-evident log between an agent and an MCP server.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/gnnyi/holdpoint/internal/approval"
	"github.com/gnnyi/holdpoint/internal/audit"
	"github.com/gnnyi/holdpoint/internal/mcpclient"
	"github.com/gnnyi/holdpoint/internal/pin"
	"github.com/gnnyi/holdpoint/internal/policy"
	"github.com/gnnyi/holdpoint/internal/proxy"
	"github.com/gnnyi/holdpoint/internal/wire"
)

const usage = `holdpoint - policy, approval and audit for MCP tool calls

  holdpoint pin    --lock tools.lock.json -- <server command>
  holdpoint run    --policy policy.json --lock tools.lock.json --audit audit.jsonl -- <server command>
  holdpoint check  --policy policy.json <tool> '<json arguments>'
  holdpoint verify --audit audit.jsonl [--head seq:hash]

Run "holdpoint <command> -h" for the options of a command.
Set HOLDPOINT_AUDIT_KEY to protect the audit log with a key (HMAC-SHA256).
`

const keyEnv = "HOLDPOINT_AUDIT_KEY"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmds := map[string]func([]string) error{"run": run, "pin": pinTools, "check": check, "verify": verify}
	cmd, ok := cmds[os.Args[1]]
	if !ok {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err := cmd(os.Args[2:]); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "holdpoint:", err)
		}
		os.Exit(1)
	}
}

func flags(name string) *flag.FlagSet {
	return flag.NewFlagSet("holdpoint "+name, flag.ContinueOnError)
}

func auditKey() []byte { return []byte(os.Getenv(keyEnv)) }

// childEnv hides the audit key from the server, which could otherwise forge
// records.
func childEnv() []string {
	return slices.DeleteFunc(os.Environ(), func(kv string) bool { return strings.HasPrefix(kv, keyEnv+"=") })
}

func run(argv []string) error {
	fs := flags("run")
	policyFile := fs.String("policy", "", "policy file (required)")
	lockFile := fs.String("lock", "", "lock file written by \"holdpoint pin\" (required)")
	auditFile := fs.String("audit", "", "audit log to append to (required)")
	addr := fs.String("approval-addr", "127.0.0.1:0", "loopback address of the approval page")
	open := fs.Bool("open", false, "open the approval page in the browser when a call first needs approval")
	if err := fs.Parse(argv); err != nil {
		return err
	}
	if *policyFile == "" || *lockFile == "" || *auditFile == "" || fs.NArg() == 0 {
		return errors.New("run needs --policy, --lock, --audit and a server command after --")
	}
	pol, err := policy.Load(*policyFile)
	if err != nil {
		return err
	}
	lock, err := pin.Load(*lockFile)
	if err != nil {
		return fmt.Errorf("%w (create it with \"holdpoint pin\")", err)
	}
	// Budgets are rebuilt from the log, so restarting does not refill them.
	log, err := audit.Open(*auditFile, auditKey(), func(r audit.Record) {
		if r.Event == "decision" && r.Action == string(policy.Allow) && r.Spent != "" {
			if at, err := time.Parse(time.RFC3339Nano, r.Time); err == nil {
				pol.Restore(r.Rule, r.Spent, at)
			}
		}
	})
	if err != nil {
		return err
	}
	logf := func(format string, a ...any) { fmt.Fprintf(os.Stderr, "holdpoint: "+format+"\n", a...) }
	defer func() {
		if err := log.Close(); err != nil {
			logf("closing the audit log: %v", err)
		}
	}()
	broker := approval.NewBroker()
	page, err := approval.Serve(*addr, broker)
	if err != nil {
		return err
	}
	defer page.Close()
	logf("approval page: %s", page.URL)
	opened := make(chan struct{}, 1)
	broker.Notify = func(r approval.Request) {
		logf("%s needs approval (%s)", r.Tool, r.ID)
		if *open {
			select {
			case opened <- struct{}{}:
				openBrowser(page.URL)
			default:
			}
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	child := exec.Command(fs.Arg(0), fs.Args()[1:]...)
	child.Env, child.Stderr = childEnv(), os.Stderr
	in, err := child.StdinPipe()
	if err != nil {
		return err
	}
	out, err := child.StdoutPipe()
	if err != nil {
		return err
	}
	if err := child.Start(); err != nil {
		return fmt.Errorf("starting server: %w", err)
	}

	p := &proxy.Proxy{Policy: pol, Lock: lock, Audit: log, Broker: broker, Logf: logf}
	stdin := &closeNotifier{r: os.Stdin, done: make(chan struct{})}
	finished := make(chan struct{})
	go func() {
		// The shutdown order of the MCP stdio transport: close stdin (the proxy
		// does), wait, terminate, kill.
		select {
		case <-stdin.done:
			if wait(finished, 5*time.Second) {
				return
			}
		case <-ctx.Done():
		case <-finished:
			return
		}
		child.Process.Signal(syscall.SIGTERM)
		if !wait(finished, 3*time.Second) {
			child.Process.Kill()
		}
	}()
	err = p.Run(ctx, stdin, os.Stdout, in, out)
	in.Close()
	close(finished)
	if werr := waitChild(child); werr != nil && err == nil && ctx.Err() == nil {
		err = fmt.Errorf("server: %w", werr)
	}
	logf("audit head: %s", log.Head())
	return err
}

func wait(done <-chan struct{}, d time.Duration) bool {
	select {
	case <-done:
		return true
	case <-time.After(d):
		return false
	}
}

// waitChild reaps a server that closed stdout but may not have exited.
func waitChild(cmd *exec.Cmd) error {
	t := time.AfterFunc(3*time.Second, func() { cmd.Process.Kill() })
	defer t.Stop()
	return cmd.Wait()
}

// closeNotifier reports when the client has closed its side.
type closeNotifier struct {
	r    io.Reader
	done chan struct{}
	seen bool
}

func (c *closeNotifier) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	if err != nil && !c.seen {
		c.seen = true
		close(c.done)
	}
	return n, err
}

func openBrowser(url string) {
	name := "xdg-open"
	if runtime.GOOS == "darwin" {
		name = "open"
	}
	cmd := exec.Command(name, url)
	if cmd.Start() == nil {
		go cmd.Wait()
	}
}

func pinTools(argv []string) error {
	fs := flags("pin")
	lockFile := fs.String("lock", "", "lock file to write (required)")
	if err := fs.Parse(argv); err != nil {
		return err
	}
	if *lockFile == "" || fs.NArg() == 0 {
		return errors.New("pin needs --lock and a server command after --")
	}
	old, err := pin.Load(*lockFile)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, err := mcpclient.Start(ctx, fs.Args(), childEnv(), os.Stderr)
	if err != nil {
		return err
	}
	defer c.Close()
	tools, err := c.Tools(ctx)
	if err != nil {
		return err
	}
	lock, err := pin.New(c.Instructions, tools)
	if err != nil {
		return err
	}
	// Print everything the model would read: this is the review.
	if c.Instructions != "" {
		fmt.Printf("server instructions:\n  %s\n\n", approval.Visible(c.Instructions))
	}
	for _, t := range tools {
		mark := ""
		if old != nil && !old.Matches(t) {
			mark = "  [new or changed]"
		}
		body, _ := json.MarshalIndent(t, "  ", "  ")
		fmt.Printf("%s%s\n  %s\n\n", approval.Visible(t["name"].(string)), mark, approval.Visible(string(body)))
	}
	if err := lock.Save(*lockFile); err != nil {
		return err
	}
	fmt.Printf("pinned %d tools to %s - read the definitions above before you rely on them\n", len(tools), *lockFile)
	return nil
}

func check(argv []string) error {
	fs := flags("check")
	policyFile := fs.String("policy", "", "policy file (required)")
	if err := fs.Parse(argv); err != nil {
		return err
	}
	if *policyFile == "" || fs.NArg() != 2 {
		return errors.New("check needs --policy, a tool name and its arguments as JSON")
	}
	pol, err := policy.Load(*policyFile)
	if err != nil {
		return err
	}
	args, err := wire.Parse([]byte(fs.Arg(1)))
	if err != nil {
		return fmt.Errorf("arguments: %w", err)
	}
	d := pol.Decide(fs.Arg(0), args)
	fmt.Printf("%s  rule=%q  %s\n", d.Action, d.Rule, d.Reason)
	return nil
}

func verify(argv []string) error {
	fs := flags("verify")
	auditFile := fs.String("audit", "", "audit log to verify (required)")
	head := fs.String("head", "", "head saved elsewhere earlier, as seq:hash")
	if err := fs.Parse(argv); err != nil {
		return err
	}
	if *auditFile == "" {
		return errors.New("verify needs --audit")
	}
	var anchor *audit.Head
	if *head != "" {
		h, err := audit.ParseHead(*head)
		if err != nil {
			return err
		}
		anchor = &h
	}
	got, err := audit.Verify(*auditFile, auditKey(), anchor, nil)
	if err != nil {
		return err
	}
	fmt.Printf("ok: %d records, head %s\n", got.Seq, got)
	if anchor == nil {
		fmt.Println("note: without --head, records removed from the end cannot be detected")
	}
	if len(auditKey()) == 0 {
		fmt.Println("note: without " + keyEnv + ", anyone who can write the file can rebuild the chain")
	}
	return nil
}
