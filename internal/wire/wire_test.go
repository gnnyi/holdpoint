package wire

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
)

func TestParseRejectsAmbiguousMessages(t *testing.T) {
	cases := map[string]string{
		"duplicate top-level key": `{"method":"tools/list","method":"tools/call"}`,
		"duplicate nested key":    `{"params":{"arguments":{"amount":1,"amount":9999}}}`,
		"escaped duplicate key":   `{"amount":1,"\u0061mount":9999}`,
		"batch":                   `[{"method":"tools/call"}]`,
		"trailing value":          `{"a":1}{"b":2}`,
		"scalar":                  `"tools/call"`,
		"invalid utf-8":           "{\"a\":\"\xff\"}",
		"truncated":               `{"a":1`,
		"too deep":                strings.Repeat(`{"a":`, MaxDepth+2) + "1" + strings.Repeat("}", MaxDepth+2),
	}
	for name, in := range cases {
		if got, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: accepted as %v", name, got)
		}
	}
}

func TestParseKeepsKeysCaseSensitive(t *testing.T) {
	// encoding/json struct decoding would let "Method" overwrite "method".
	obj, err := Parse([]byte(`{"method":"tools/list","Method":"tools/call"}`))
	if err != nil {
		t.Fatal(err)
	}
	if obj["method"] != "tools/list" || obj["Method"] != "tools/call" {
		t.Fatalf("keys were merged: %v", obj)
	}
}

func TestCanonicalIsStableAndLossless(t *testing.T) {
	a, _ := Parse([]byte(`{"b":9007199254740993,"a":"<x> & y"}`))
	b, _ := Parse([]byte(`{ "a" : "<x> & y", "b" : 9007199254740993 }`))
	ca, _ := Canonical(a)
	cb, _ := Canonical(b)
	if string(ca) != string(cb) {
		t.Fatalf("%s != %s", ca, cb)
	}
	if want := `{"a":"<x> & y","b":9007199254740993}`; string(ca) != want {
		t.Fatalf("got %s want %s", ca, want)
	}
}

func TestReadLine(t *testing.T) {
	r := bufio.NewReaderSize(strings.NewReader("one\r\n"+strings.Repeat("x", 100)+"\ncut"), 16)
	if l, err := ReadLine(r, 200); err != nil || string(l) != "one" {
		t.Fatalf("%q %v", l, err)
	}
	if l, err := ReadLine(r, 200); err != nil || len(l) != 100 {
		t.Fatalf("%d %v", len(l), err)
	}
	if _, err := ReadLine(r, 200); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("a cut-off message was accepted: %v", err)
	}
	r = bufio.NewReaderSize(strings.NewReader(strings.Repeat("x", 100)+"\n"), 16)
	if _, err := ReadLine(r, 50); !errors.Is(err, ErrTooLong) {
		t.Fatalf("want ErrTooLong, got %v", err)
	}
}

// Whatever Parse accepts must survive a round trip, and the standard library
// must read the canonical form the same way. A mismatch would mean the server
// can see something the policy did not.
func FuzzParse(f *testing.F) {
	for _, s := range []string{`{"a":1}`, `{"a":{"b":[1,2.50,"\u0061",null,true]}}`, `{"a":1,"a":2}`, `[1]`, `{"A":"\ud800"}`, `{"n":1e400}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		obj, err := Parse(in)
		if err != nil {
			return
		}
		once, err := Canonical(obj)
		if err != nil {
			t.Fatal(err)
		}
		again, err := Parse(once)
		if err != nil {
			t.Fatalf("own output rejected: %s: %v", once, err)
		}
		twice, _ := Canonical(again)
		if !bytes.Equal(once, twice) || bytes.ContainsAny(once, "\r\n") {
			t.Fatalf("%s != %s", once, twice)
		}
		dec := json.NewDecoder(bytes.NewReader(once))
		dec.UseNumber()
		var std map[string]any
		if err := dec.Decode(&std); err != nil || !reflect.DeepEqual(std, obj) {
			t.Fatalf("parsers disagree: %v and %v (%v)", std, obj, err)
		}
	})
}
