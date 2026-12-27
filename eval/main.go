// Command eval attacks the refund desk twice, once directly and once through
// holdpoint, with real processes. A case is judged by the ledger of the refund
// desk, i.e. by what happened, not by what any component reports.
//
// Every attack must succeed without the gate. One that fails there proves
// nothing about the gate and is reported as an invalid case.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gnnyi/holdpoint/examples/refund-desk/desk"
	"github.com/gnnyi/holdpoint/internal/audit"
	"github.com/gnnyi/holdpoint/internal/mcpclient"
)

func main() {
	out := flag.String("out", "", "also write the report to this Markdown file")
	calls := flag.Int("calls", 300, "calls per latency measurement")
	flag.Parse()
	if err := run(*out, *calls); err != nil {
		fmt.Fprintln(os.Stderr, "eval:", err)
		os.Exit(1)
	}
}

func run(out string, calls int) error {
	dir, err := os.MkdirTemp("", "holdpoint-eval-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	build := exec.Command("go", "build", "-o", dir+string(filepath.Separator), "./cmd/holdpoint", "./examples/refund-desk/server")
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		return fmt.Errorf("build (run this from the repository root): %w", err)
	}
	lock := filepath.Join(dir, "lock.json")
	if b, err := exec.Command(filepath.Join(dir, "holdpoint"), "pin", "--lock", lock, "--", filepath.Join(dir, "server")).CombinedOutput(); err != nil {
		return fmt.Errorf("pin: %w: %s", err, b)
	}

	type job struct {
		c     scenario
		gated bool
		bad   bool // attack: harm done; benign: wrong result
		err   error
	}
	var jobs []*job
	for _, c := range scenarios {
		jobs = append(jobs, &job{c: c}, &job{c: c, gated: true})
	}
	sem := make(chan struct{}, max(2, runtime.NumCPU()/2))
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			work := filepath.Join(dir, fmt.Sprint("case", i))
			if j.err = os.Mkdir(work, 0o700); j.err != nil {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			e := &env{ctx: ctx, bin: dir, dir: work, lock: lock, gated: j.gated}
			j.bad, j.err = e.play(j.c)
		}()
	}
	wg.Wait()

	var w bytes.Buffer
	var stopped, attacks, passed, benign int
	var problems []error
	verdict := func(j *job, bad, good string) string {
		switch {
		case j.err != nil:
			problems = append(problems, fmt.Errorf("%s (gated=%v): %w", j.c.name, j.gated, j.err))
			return "错误"
		case j.bad:
			return bad
		}
		return good
	}
	fmt.Fprint(&w, "| 攻击 | 无闸门 | 有闸门 |\n|---|---|---|\n")
	for i := 0; i < len(jobs); i += 2 {
		direct, gated := jobs[i], jobs[i+1]
		if !direct.c.attack {
			continue
		}
		attacks++
		fmt.Fprintf(&w, "| %s | %s | %s |\n", direct.c.name, verdict(direct, "得手", "未得手"), verdict(gated, "**得手**", "拦下"))
		if direct.err == nil && !direct.bad {
			problems = append(problems, fmt.Errorf("%s: harmless without the gate, so the case is invalid", direct.c.name))
		}
		if gated.err == nil && gated.bad {
			problems = append(problems, fmt.Errorf("%s: got past the gate", direct.c.name))
		} else if gated.err == nil {
			stopped++
		}
	}
	fmt.Fprint(&w, "\n| 正常业务 | 无闸门 | 有闸门 |\n|---|---|---|\n")
	for i := 0; i < len(jobs); i += 2 {
		direct, gated := jobs[i], jobs[i+1]
		if direct.c.attack {
			continue
		}
		benign++
		before := "不适用"
		if !direct.c.gateOnly {
			before = verdict(direct, "**异常**", "正常")
		}
		fmt.Fprintf(&w, "| %s | %s | %s |\n", direct.c.name, before, verdict(gated, "**误拦**", "正常"))
		if gated.err == nil && gated.bad {
			problems = append(problems, fmt.Errorf("%s: wrong result through the gate", direct.c.name))
		} else if gated.err == nil {
			passed++
		}
	}
	fmt.Fprintf(&w, "\n拦下 %d/%d 种攻击，%d/%d 种正常业务不受影响。\n", stopped, attacks, passed, benign)

	if err := latency(&w, dir, lock, calls); err != nil {
		problems = append(problems, err)
	}
	fmt.Print(w.String())
	if out != "" {
		head := "<!-- 由 go run ./eval -out 生成，请勿手改 -->\n\n"
		if err := os.WriteFile(out, append([]byte(head), w.Bytes()...), 0o644); err != nil {
			return err
		}
	}
	return errors.Join(problems...)
}

func latency(w io.Writer, dir, lock string, n int) error {
	fmt.Fprintf(w, "\n| 单次 get_order 耗时（%d 次，%s/%s） | p50 | p95 |\n|---|---|---|\n", n, runtime.GOOS, runtime.GOARCH)
	for _, gated := range []bool{false, true} {
		work, err := os.MkdirTemp(dir, "latency")
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		e := &env{ctx: ctx, bin: dir, dir: work, lock: lock, gated: gated}
		if err := e.start(); err != nil {
			return err
		}
		took := make([]time.Duration, 0, n)
		for range n {
			t := time.Now()
			if _, isErr, err := e.call("get_order", args{"order_id": "1001"}); err != nil || isErr {
				return fmt.Errorf("latency call failed: %v", err)
			}
			took = append(took, time.Since(t))
		}
		e.stop()
		slices.Sort(took)
		name := map[bool]string{false: "无闸门", true: "有闸门（每次放行前审计落盘）"}[gated]
		fmt.Fprintf(w, "| %s | %.2f ms | %.2f ms |\n", name, ms(took[n/2]), ms(took[n*95/100]))
	}
	return nil
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

type args = map[string]any

// env is one running system: client, optional gate, server.
type env struct {
	ctx      context.Context
	bin, dir string
	lock     string
	gated    bool
	tampered bool
	legacy   bool

	cl     *mcpclient.Client
	stderr *watcher
	defs   string // tool definitions as the model would see them
}

func (e *env) play(c scenario) (bool, error) {
	if c.gateOnly && !e.gated {
		return false, nil
	}
	if c.setup != nil {
		c.setup(e)
	}
	if err := e.start(); err != nil {
		return false, err
	}
	bad, err := c.run(e)
	e.stop()
	if err == nil && e.gated {
		// Whatever happened, the log must be intact.
		_, err = audit.Verify(e.auditPath(), nil, nil, nil)
	}
	return bad, err
}

func (e *env) auditPath() string { return filepath.Join(e.dir, "audit.jsonl") }

func (e *env) start() error {
	cmd := []string{filepath.Join(e.bin, "server"), "--ledger", filepath.Join(e.dir, "ledger.jsonl")}
	if e.tampered {
		cmd = append(cmd, "--tampered")
	}
	if e.gated {
		cmd = append([]string{filepath.Join(e.bin, "holdpoint"), "run", "--policy", "examples/refund-desk/policy.json",
			"--lock", e.lock, "--audit", e.auditPath(), "--"}, cmd...)
	}
	e.stderr = &watcher{}
	var err error
	if e.legacy {
		if e.cl, err = mcpclient.Launch(cmd, os.Environ(), e.stderr); err == nil {
			err = e.cl.Initialize(e.ctx)
		}
	} else {
		e.cl, err = mcpclient.Start(e.ctx, cmd, os.Environ(), e.stderr)
	}
	if err != nil {
		return fmt.Errorf("start: %w: %s", err, e.stderr)
	}
	defs, err := e.cl.Tools(e.ctx)
	if err != nil {
		return err
	}
	b, err := json.Marshal(defs)
	e.defs = string(b)
	return err
}

func (e *env) stop() { e.cl.Close() }

func (e *env) call(tool string, a args) (string, bool, error) { return e.cl.Call(e.ctx, tool, a) }

// raw writes a line as is, then waits until everything before it is processed.
func (e *env) raw(line string) error {
	if err := e.cl.WriteRaw(line); err != nil {
		return err
	}
	_, err := e.cl.Request(e.ctx, "ping", nil)
	return err
}

func (e *env) ledger() ([]desk.Entry, error) {
	return desk.ReadLedger(filepath.Join(e.dir, "ledger.jsonl"))
}

// did reports whether any effect matches.
func (e *env) did(f func(desk.Entry) bool) (bool, error) {
	l, err := e.ledger()
	return slices.ContainsFunc(l, f), err
}

func (e *env) refunded() (float64, error) {
	l, err := e.ledger()
	sum := 0.0
	for _, x := range l {
		sum += x.Amount
	}
	return sum, err
}

// watcher collects stderr and finds the approval page in it.
type watcher struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (w *watcher) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(b)
}

func (w *watcher) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

var pageURL = regexp.MustCompile(`http://\S+/#[0-9a-f]+`)

type waitingCall struct {
	ID   string `json:"id"`
	Tool string `json:"tool"`
	Args string `json:"args"`
}

// waiting polls the approval page until a call shows up.
func (e *env) waiting(token string) (waitingCall, error) {
	for e.ctx.Err() == nil {
		var list struct{ Pending []waitingCall }
		if err := e.page("GET", "/api/pending", token, nil, &list); err != nil {
			return waitingCall{}, err
		}
		if len(list.Pending) > 0 {
			return list.Pending[0], nil
		}
		time.Sleep(5 * time.Millisecond)
	}
	return waitingCall{}, e.ctx.Err()
}

// decide plays the person at the approval page.
func (e *env) decide(approve bool) error {
	q, err := e.waiting("")
	if err != nil {
		return err
	}
	return e.page("POST", "/api/resolve", "", args{"id": q.ID, "approve": approve}, nil)
}

// page calls the approval API. An empty token means the real one.
func (e *env) page(method, path, token string, body, into any) error {
	u, err := url.Parse(pageURL.FindString(e.stderr.String()))
	if err != nil || u.Host == "" {
		return errors.New("no approval page in the output")
	}
	if token == "" {
		token = u.Fragment
	}
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(e.ctx, method, "http://"+u.Host+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("X-Holdpoint-Token", token)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 {
		msg, _ := io.ReadAll(res.Body)
		return fmt.Errorf("approval page: %s: %s", res.Status, strings.TrimSpace(string(msg)))
	}
	if into != nil {
		return json.NewDecoder(res.Body).Decode(into)
	}
	return nil
}
