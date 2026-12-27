package audit

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func newLog(t *testing.T, key []byte, n int) (string, Head) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := range n {
		if err := l.Append(Record{Event: "decision", Tool: "refund", Args: map[string]any{"amount": i, "note": "<退款>"}}, false); err != nil {
			t.Fatal(err)
		}
	}
	h := l.Head()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return path, h
}

func edit(t *testing.T, path string, f func(lines []string) []string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := f(strings.SplitAfter(strings.TrimSuffix(string(b), "\n"), "\n"))
	out := strings.Join(lines, "")
	if !strings.HasSuffix(out, "\n") {
		out += "\n"
	}
	if err := os.WriteFile(path, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestIntactLogVerifies(t *testing.T) {
	for _, key := range [][]byte{nil, []byte("secret")} {
		path, h := newLog(t, key, 5)
		got, err := Verify(path, key, &h, nil)
		if err != nil || got != h || h.Seq != 5 {
			t.Fatalf("%v %v", got, err)
		}
	}
}

func TestTamperingIsDetected(t *testing.T) {
	cases := map[string]func([]string) []string{
		"edited value":   func(l []string) []string { l[2] = strings.Replace(l[2], `"amount":2`, `"amount":9`, 1); return l },
		"added field":    func(l []string) []string { l[2] = strings.Replace(l[2], `{`, `{"aaa":1,`, 1); return l },
		"deleted record": func(l []string) []string { return append(l[:2], l[3:]...) },
		"first deleted":  func(l []string) []string { return l[1:] },
		"swapped":        func(l []string) []string { l[1], l[2] = l[2], l[1]; return l },
		"duplicated":     func(l []string) []string { return append(l, l[4]) },
		"half a line":    func(l []string) []string { l[4] = l[4][:20]; return l },
		"garbage":        func(l []string) []string { return append(l, "\n???\n") },
	}
	for name, f := range cases {
		path, _ := newLog(t, nil, 5)
		edit(t, path, f)
		if _, err := Verify(path, nil, nil, nil); err == nil {
			t.Errorf("%s: not detected", name)
		}
		if l, err := Open(path, nil, nil); err == nil {
			l.Close()
			t.Errorf("%s: a broken log was extended", name)
		}
	}
}

// The chain alone cannot see a cut tail. This test pins down that limit and
// shows that a saved head closes it.
func TestTruncationNeedsASavedHead(t *testing.T) {
	path, h := newLog(t, []byte("k"), 5)
	edit(t, path, func(l []string) []string { return l[:3] })
	if _, err := Verify(path, []byte("k"), nil, nil); err != nil {
		t.Fatalf("expected the shorter chain to look valid, got %v", err)
	}
	if _, err := Verify(path, []byte("k"), &h, nil); err == nil {
		t.Fatal("truncation not detected against the saved head")
	}
}

// Without a key the whole log can be rebuilt. With a key it cannot, and a
// saved head catches it either way.
func TestRewriteWithoutTheKeyIsDetected(t *testing.T) {
	path, h := newLog(t, []byte("k"), 3)
	forged, _ := newLog(t, nil, 3)
	b, _ := os.ReadFile(forged)
	os.WriteFile(path, b, 0o600)
	if _, err := Verify(path, []byte("k"), nil, nil); err == nil {
		t.Fatal("a chain rebuilt without the key verified")
	}
	if _, err := Verify(path, nil, &h, nil); err == nil {
		t.Fatal("a rewritten chain matched the saved head")
	}
}

func TestReopenContinuesTheChain(t *testing.T) {
	path, _ := newLog(t, nil, 2)
	seen := 0
	l, err := Open(path, nil, func(Record) { seen++ })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, nil, nil); err == nil {
		t.Fatal("two writers opened the same log")
	}
	l.Append(Record{Event: "x"}, true)
	l.Close()
	if h, err := Verify(path, nil, nil, nil); err != nil || h.Seq != 3 || seen != 2 {
		t.Fatalf("%v %v seen=%d", h, err, seen)
	}
}

func TestConcurrentAppends(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.jsonl")
	l, err := Open(path, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l.Append(Record{Event: "x", Call: fmt.Sprint(i)}, false)
		}()
	}
	wg.Wait()
	l.Close()
	if h, err := Verify(path, nil, nil, nil); err != nil || h.Seq != 40 {
		t.Fatalf("%v %v", h, err)
	}
}

func TestWriteFailureIsSticky(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.jsonl")
	l, _ := Open(path, nil, nil)
	l.f.Close() // the disk goes away
	for range 2 {
		if err := l.Append(Record{Event: "x"}, true); err == nil {
			t.Fatal("append reported success without writing")
		}
	}
	if b, _ := os.ReadFile(path); !bytes.Equal(b, nil) {
		t.Fatal("unexpected content")
	}
}

func TestParseHead(t *testing.T) {
	good := "3:" + strings.Repeat("a", 64)
	if h, err := ParseHead(good); err != nil || h.String() != good {
		t.Fatalf("%v %v", h, err)
	}
	for _, s := range []string{"", "3", "3:abc", "x:" + strings.Repeat("a", 64), "0:" + strings.Repeat("a", 64)} {
		if _, err := ParseHead(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}
