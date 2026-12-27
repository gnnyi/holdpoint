// Package audit keeps an append-only log in which every record includes the
// hash of the one before it, so editing, deleting or reordering a record breaks
// every hash that follows.
//
// What the chain can and cannot prove:
//
//   - Without a key anyone who can write the file can rebuild the whole chain.
//     With a key (HMAC) they also need the key.
//   - Cutting records off the end leaves a valid, shorter chain. Detecting that
//     needs a head (seq:hash) stored somewhere else; see Verify.
package audit

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gnnyi/holdpoint/internal/wire"
)

const maxRecord = 32 << 20

// Record is one line of the log.
type Record struct {
	Seq     int64  `json:"seq"`
	Time    string `json:"time"`
	Event   string `json:"event"`
	Session string `json:"session,omitempty"`
	Call    string `json:"call,omitempty"` // ties decision, approval and outcome together
	Tool    string `json:"tool,omitempty"`
	Args    any    `json:"args,omitempty"`
	Action  string `json:"action,omitempty"`
	Rule    string `json:"rule,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Spent   string `json:"spent,omitempty"`
	Status  string `json:"status,omitempty"`
	Result  string `json:"result_sha256,omitempty"`
	Prev    string `json:"prev"`
	Hash    string `json:"hash,omitempty"`
}

// Head identifies the last record of a chain.
type Head struct {
	Seq  int64
	Hash string
}

func (h Head) String() string { return fmt.Sprintf("%d:%s", h.Seq, h.Hash) }

// ParseHead reads the "seq:hash" form printed by String.
func ParseHead(s string) (Head, error) {
	seq, hash, ok := strings.Cut(s, ":")
	n, err := strconv.ParseInt(seq, 10, 64)
	if !ok || err != nil || n < 1 || len(hash) != 64 {
		return Head{}, errors.New("head must look like 42:<64 hex characters>")
	}
	return Head{n, hash}, nil
}

// Log appends records. It is safe for concurrent use.
type Log struct {
	mu   sync.Mutex
	f    *os.File
	key  []byte
	head Head
	err  error // first write failure; the log refuses everything after it
}

// Open verifies the existing log and prepares to append. visit sees every
// existing record. A log that does not verify is never extended.
func Open(path string, key []byte, visit func(Record)) (*Log, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lock(f); err != nil {
		f.Close()
		return nil, fmt.Errorf("audit log %s is in use by another process: %w", path, err)
	}
	head, err := verify(f, key, visit)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("audit log %s: %w", path, err)
	}
	return &Log{f: f, key: key, head: head}, nil
}

// Append writes a record. With sync it returns only once the record is on disk,
// which is what lets the caller act on it afterwards.
func (l *Log) Append(r Record, sync bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return l.err
	}
	r.Seq, r.Prev, r.Hash = l.head.Seq+1, l.head.Hash, ""
	r.Time = time.Now().UTC().Format(time.RFC3339Nano)
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	obj, err := wire.Parse(raw)
	if err != nil {
		return err
	}
	sum, err := digest(obj, l.key)
	if err != nil {
		return err
	}
	obj["hash"] = sum
	line, err := wire.Canonical(obj)
	if err != nil {
		return err
	}
	if _, err := l.f.Write(append(line, '\n')); err != nil {
		l.err = fmt.Errorf("audit log is broken: %w", err)
		return l.err
	}
	if sync {
		if err := l.f.Sync(); err != nil {
			l.err = fmt.Errorf("audit log is broken: %w", err)
			return l.err
		}
	}
	l.head = Head{r.Seq, sum}
	return nil
}

// Head returns the current end of the chain.
func (l *Log) Head() Head {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.head
}

// Close flushes and releases the log.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return errors.Join(l.f.Sync(), l.f.Close())
}

// Verify checks a log file. If anchor is set, the chain must contain exactly
// that record, which exposes truncation and full rewrites.
func Verify(path string, key []byte, anchor *Head, visit func(Record)) (Head, error) {
	f, err := os.Open(path)
	if err != nil {
		return Head{}, err
	}
	defer f.Close()
	found := false
	head, err := verify(f, key, func(r Record) {
		if anchor != nil && r.Seq == anchor.Seq && r.Hash == anchor.Hash {
			found = true
		}
		if visit != nil {
			visit(r)
		}
	})
	if err != nil {
		return head, err
	}
	if anchor != nil && !found {
		if head.Seq < anchor.Seq {
			return head, fmt.Errorf("log ends at record %d but the saved head is %d: records were removed", head.Seq, anchor.Seq)
		}
		return head, fmt.Errorf("record %d differs from the saved head: the log was rewritten", anchor.Seq)
	}
	return head, nil
}

func verify(r io.Reader, key []byte, visit func(Record)) (Head, error) {
	var head Head
	br := bufio.NewReader(r)
	for {
		line, err := wire.ReadLine(br, maxRecord)
		if errors.Is(err, io.EOF) {
			return head, nil
		}
		n := head.Seq + 1
		if err != nil {
			return head, fmt.Errorf("record %d: %w", n, err)
		}
		obj, err := wire.Parse(line)
		if err != nil {
			return head, fmt.Errorf("record %d: %w", n, err)
		}
		var rec Record
		if err := json.Unmarshal(line, &rec); err != nil {
			return head, fmt.Errorf("record %d: %w", n, err)
		}
		if rec.Seq != n || rec.Prev != head.Hash {
			return head, fmt.Errorf("record %d: chain is broken (found seq %d)", n, rec.Seq)
		}
		delete(obj, "hash")
		want, err := digest(obj, key)
		if err != nil {
			return head, err
		}
		if !hmac.Equal([]byte(want), []byte(rec.Hash)) {
			return head, fmt.Errorf("record %d: hash does not match (edited, or wrong key)", n)
		}
		head = Head{rec.Seq, rec.Hash}
		if visit != nil {
			visit(rec)
		}
	}
}

func digest(obj wire.Object, key []byte) (string, error) {
	b, err := wire.Canonical(obj)
	if err != nil {
		return "", err
	}
	var h hash.Hash
	if len(key) > 0 {
		h = hmac.New(sha256.New, key)
	} else {
		h = sha256.New()
	}
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil)), nil
}
