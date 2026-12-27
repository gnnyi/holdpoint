// Package wire parses MCP stdio messages strictly and writes them back in one
// canonical form.
//
// A security proxy must never forward bytes it did not understand. If the proxy
// and the server read the same line differently (duplicate keys, "Method"
// versus "method", a JSON-RPC batch), the policy judges one call while the
// server runs another. So every message is decoded with strict rules, and what
// goes out is re-encoded from the decoded value, never the original bytes.
package wire

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

// MaxDepth bounds nesting so a hostile message cannot exhaust the stack.
const MaxDepth = 64

// Object is a decoded JSON object. Keys are case-sensitive and numbers stay
// json.Number, so 9007199254740993 is not silently rounded to a float.
type Object = map[string]any

// Parse decodes exactly one JSON object and rejects anything ambiguous.
func Parse(line []byte) (Object, error) {
	if !utf8.Valid(line) {
		return nil, errors.New("message is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	v, err := decodeValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after JSON value")
	}
	obj, ok := v.(Object)
	if !ok {
		return nil, errors.New("message must be a single JSON object (batches are not accepted)")
	}
	return obj, nil
}

// decodeValue walks tokens by hand because json.Unmarshal silently keeps the
// last of two duplicate keys.
func decodeValue(dec *json.Decoder, depth int) (any, error) {
	if depth > MaxDepth {
		return nil, fmt.Errorf("nesting deeper than %d", MaxDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil // string, json.Number, bool or nil
	}
	switch delim {
	case '{':
		obj := Object{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key := keyTok.(string) // the decoder guarantees string keys
			if _, dup := obj[key]; dup {
				return nil, fmt.Errorf("duplicate key %q", key)
			}
			if obj[key], err = decodeValue(dec, depth+1); err != nil {
				return nil, err
			}
		}
		_, err := dec.Token()
		return obj, err
	case '[':
		arr := []any{}
		for dec.More() {
			v, err := decodeValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		_, err := dec.Token()
		return arr, err
	}
	return nil, fmt.Errorf("unexpected delimiter %v", delim)
}

// Canonical encodes v deterministically: object keys sorted, no HTML escaping,
// no trailing newline. Equal values always produce equal bytes, which is what
// makes hashing tool definitions and audit records meaningful.
func Canonical(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// ErrTooLong is returned by ReadLine when a line exceeds the limit.
var ErrTooLong = errors.New("message exceeds size limit")

// ReadLine reads one newline-terminated message, up to limit bytes. An
// unterminated final fragment is an error, not a message: it was cut off.
func ReadLine(r *bufio.Reader, limit int) ([]byte, error) {
	var line []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if len(line)+len(chunk) > limit {
			return nil, ErrTooLong
		}
		line = append(line, chunk...)
		switch {
		case err == nil:
			return bytes.TrimRight(line, "\r\n"), nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF) && len(bytes.TrimSpace(line)) > 0:
			return nil, io.ErrUnexpectedEOF
		default:
			return nil, err
		}
	}
}
