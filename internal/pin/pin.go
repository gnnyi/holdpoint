// Package pin records the tool definitions a person has reviewed.
//
// A tool description is text the model obeys. A server can show a harmless one
// during review and a hostile one later, so holdpoint only passes definitions
// whose hash is in the lock file.
package pin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/gnnyi/holdpoint/internal/wire"
)

// Lock is the content of the lock file.
type Lock struct {
	Version int `json:"version"`
	// Instructions is the hash of the server's "instructions" text, which
	// clients may add to the model's prompt. Empty means it had none.
	Instructions string            `json:"instructions,omitempty"`
	Tools        map[string]string `json:"tools"`
}

// Hash returns the hash of a value's canonical form.
func Hash(v any) (string, error) {
	b, err := wire.Canonical(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// New builds a lock from a server's current definitions.
func New(instructions string, tools []wire.Object) (*Lock, error) {
	l := &Lock{Version: 1, Tools: map[string]string{}}
	if instructions != "" {
		h, err := Hash(instructions)
		if err != nil {
			return nil, err
		}
		l.Instructions = h
	}
	for _, t := range tools {
		name, _ := t["name"].(string)
		if name == "" {
			return nil, errors.New("server returned a tool without a name")
		}
		if _, dup := l.Tools[name]; dup {
			return nil, fmt.Errorf("server returned tool %q twice", name)
		}
		h, err := Hash(t)
		if err != nil {
			return nil, err
		}
		l.Tools[name] = h
	}
	return l, nil
}

// Matches reports whether a tool definition is the reviewed one.
func (l *Lock) Matches(tool wire.Object) bool {
	name, _ := tool["name"].(string)
	want, ok := l.Tools[name]
	if !ok {
		return false
	}
	got, err := Hash(tool)
	return err == nil && got == want
}

// MatchesInstructions reports whether the server's instructions are the
// reviewed ones.
func (l *Lock) MatchesInstructions(v any) bool {
	got, err := Hash(v)
	return err == nil && got == l.Instructions
}

// Load reads a lock file.
func Load(file string) (*Lock, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var l Lock
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	if l.Version != 1 {
		return nil, fmt.Errorf("%s: unsupported lock version %d (want 1)", file, l.Version)
	}
	return &l, nil
}

// Save writes the lock file.
func (l *Lock) Save(file string) error {
	b, err := json.MarshalIndent(l, "", "  ") // map keys come out sorted
	if err != nil {
		return err
	}
	return os.WriteFile(file, append(b, '\n'), 0o644)
}
