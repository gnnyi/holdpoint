package approval

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

type answer struct {
	ok  bool
	err error
}

func ask(ctx context.Context, b *Broker, id string) <-chan answer {
	started := make(chan struct{})
	b.Notify = func(Request) { close(started) }
	out := make(chan answer, 1)
	go func() {
		ok, err := b.Ask(ctx, Request{ID: id, Tool: "refund", Args: "{}"})
		out <- answer{ok, err}
	}()
	<-started
	return out
}

func TestDecisionReachesTheWaiter(t *testing.T) {
	for _, want := range []bool{true, false} {
		b := NewBroker()
		got := ask(context.Background(), b, "a")
		if err := b.Resolve("a", want); err != nil {
			t.Fatal(err)
		}
		if a := <-got; a.ok != want || a.err != nil {
			t.Fatalf("%+v", a)
		}
		if err := b.Resolve("a", true); !errors.Is(err, ErrGone) {
			t.Fatal("a request was decided twice")
		}
	}
}

func TestTimeoutDenies(t *testing.T) {
	b := NewBroker()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if a := <-ask(ctx, b, "a"); a.ok || !errors.Is(a.err, context.DeadlineExceeded) {
		t.Fatalf("%+v", a)
	}
	if err := b.Resolve("a", true); !errors.Is(err, ErrGone) {
		t.Fatal("approved after the deadline")
	}
	if len(b.Pending()) != 0 {
		t.Fatal("request leaked")
	}
}

// When approval and cancellation arrive together, select picks either one at
// random. Cancellation must win every time.
func TestCancellationBeatsApproval(t *testing.T) {
	for range 500 {
		b := NewBroker()
		ctx, cancel := context.WithCancel(context.Background())
		b.Notify = func(Request) {
			b.Resolve("a", true) // both are ready before Ask starts waiting
			cancel()
		}
		if ok, _ := b.Ask(ctx, Request{ID: "a"}); ok {
			t.Fatal("a cancelled call was approved")
		}
	}
}

func TestPageAccessControl(t *testing.T) {
	b := NewBroker()
	s, err := Serve("127.0.0.1:0", b)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	u, _ := url.Parse(s.URL)
	token := u.Fragment
	base := "http://" + u.Host
	do := func(method, path, tok, host, body string) *http.Response {
		req, _ := http.NewRequest(method, base+path, strings.NewReader(body))
		if tok != "" {
			req.Header.Set(tokenHeader, tok)
		}
		if host != "" {
			req.Host = host
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { res.Body.Close() })
		return res
	}

	got := ask(context.Background(), b, "a")
	approve := `{"id":"a","approve":true}`
	for name, c := range map[string]struct {
		res  *http.Response
		want int
	}{
		"no token":        {do("POST", "/api/resolve", "", "", approve), 401},
		"wrong token":     {do("POST", "/api/resolve", strings.Repeat("0", 64), "", approve), 401},
		"dns rebinding":   {do("POST", "/api/resolve", token, "evil.example", approve), 403},
		"get to resolve":  {do("GET", "/api/resolve", token, "", ""), 405},
		"no decision":     {do("POST", "/api/resolve", token, "", `{"id":"a"}`), 400},
		"unknown request": {do("POST", "/api/resolve", token, "", `{"id":"b","approve":true}`), 409},
		"page itself":     {do("GET", "/", "", "", ""), 200},
	} {
		if c.res.StatusCode != c.want {
			t.Errorf("%s: status %d, want %d", name, c.res.StatusCode, c.want)
		}
	}
	select {
	case a := <-got:
		t.Fatalf("decided without a valid request: %+v", a)
	default:
	}

	var list struct{ Pending []Request }
	json.NewDecoder(do("GET", "/api/pending", token, "", "").Body).Decode(&list)
	if len(list.Pending) != 1 || list.Pending[0].ID != "a" {
		t.Fatalf("%+v", list)
	}
	if res := do("POST", "/api/resolve", token, "", approve); res.StatusCode != 204 {
		t.Fatal(res.Status)
	}
	if a := <-got; !a.ok {
		t.Fatalf("%+v", a)
	}
}

func TestPageOnlyListensOnLoopback(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:0", ":0", "localhost:0", "192.168.1.5:0"} {
		if s, err := Serve(addr, NewBroker()); err == nil {
			s.Close()
			t.Errorf("%s accepted", addr)
		}
	}
}

func TestVisibleRevealsHiddenCharacters(t *testing.T) {
	for in, want := range map[string]string{
		"退款 50 元\n": "退款 50 元\n",
		"a\u202eb":  `a\u{202e}b`,
		"1\u200b0":  `1\u{200b}0`,
		"x\ty\r":    `x\u{0009}y\u{000d}`,
	} {
		if got := Visible(in); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}
