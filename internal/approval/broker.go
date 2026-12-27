// Package approval holds tool calls until a person decides.
package approval

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"
)

// Request is what the person sees. The proxy forwards the very call described
// here, so what is approved is what runs.
type Request struct {
	ID       string    `json:"id"`
	Tool     string    `json:"tool"`
	Args     string    `json:"args"`
	Rule     string    `json:"rule"`
	Reason   string    `json:"reason"`
	Deadline time.Time `json:"deadline"`
}

type item struct {
	req Request
	ctx context.Context
	ch  chan bool // buffered, so Resolve never blocks on a waiter that left
}

// MaxPending limits how many calls can wait at once. A hijacked agent could
// otherwise bury one harmful request under a hundred harmless ones and count on
// the person clicking through.
const MaxPending = 10

// Broker connects waiting calls to decisions.
type Broker struct {
	mu      sync.Mutex
	pending map[string]*item
	// Notify, if set, is called when a request starts waiting.
	Notify func(Request)
}

func NewBroker() *Broker { return &Broker{pending: map[string]*item{}} }

// ErrGone means the request was already decided, cancelled or timed out.
var ErrGone = errors.New("request is no longer pending")

// ErrBusy means MaxPending requests are already waiting.
var ErrBusy = errors.New("too many requests are waiting for approval")

// Ask blocks until someone decides or ctx ends. Every path other than an
// explicit approval returns false.
func (b *Broker) Ask(ctx context.Context, req Request) (bool, error) {
	it := &item{req: req, ctx: ctx, ch: make(chan bool, 1)}
	b.mu.Lock()
	if len(b.pending) >= MaxPending {
		b.mu.Unlock()
		return false, ErrBusy
	}
	b.pending[req.ID] = it
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		delete(b.pending, req.ID)
		b.mu.Unlock()
	}()
	if b.Notify != nil {
		b.Notify(req)
	}
	select {
	case ok := <-it.ch:
		// select picks at random when both are ready, so an approval that
		// arrives together with a cancellation must be checked again.
		if err := ctx.Err(); err != nil {
			return false, err
		}
		return ok, nil
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

// Resolve records a decision. Each request can be decided once.
func (b *Broker) Resolve(id string, approve bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	it, ok := b.pending[id]
	if !ok || it.ctx.Err() != nil {
		return ErrGone
	}
	delete(b.pending, id)
	it.ch <- approve
	return nil
}

// Pending lists waiting requests, the most urgent first.
func (b *Broker) Pending() []Request {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]Request, 0, len(b.pending))
	for _, it := range b.pending {
		out = append(out, it.req)
	}
	slices.SortFunc(out, func(x, y Request) int { return x.Deadline.Compare(y.Deadline) })
	return out
}
