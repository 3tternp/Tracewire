package logparse

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/3tternp/tracewire/internal/store"
)

type counter struct {
	n    atomic.Int64
	last atomic.Int64 // unix seconds
}

// Registry holds the active parsers. User parsers are tried first (in order),
// then the built-in ones. SetUser replaces the user parsers atomically, so a
// parser saved in the UI takes effect for the next line without a restart.
type Registry struct {
	mu       sync.RWMutex
	user     []*Parser
	builtin  []*Parser
	counters sync.Map // id -> *counter
}

// NewRegistry returns a registry with the built-in parsers loaded.
func NewRegistry() *Registry {
	r := &Registry{}
	for _, p := range builtins() {
		p := p
		p.Builtin = true
		if err := p.Compile(); err != nil {
			panic(fmt.Sprintf("built-in parser %s: %v", p.ID, err))
		}
		r.builtin = append(r.builtin, &p)
	}
	return r
}

// SetUser validates and installs the user parsers. If any is invalid nothing changes.
func (r *Registry) SetUser(ps []Parser) error {
	next := make([]*Parser, 0, len(ps))
	ids := map[string]bool{}
	for i := range ps {
		p := ps[i]
		p.Builtin = false
		if err := p.Compile(); err != nil {
			return fmt.Errorf("parser %q: %w", p.ID, err)
		}
		if ids[p.ID] {
			return fmt.Errorf("duplicate parser id %q", p.ID)
		}
		ids[p.ID] = true
		next = append(next, &p)
	}
	r.mu.Lock()
	r.user = next
	r.mu.Unlock()
	return nil
}

// Parse tries every parser in order and returns the first match.
func (r *Registry) Parse(line string, now time.Time) (store.Event, *Parser, bool) {
	r.mu.RLock()
	user, builtin := r.user, r.builtin
	r.mu.RUnlock()
	for _, set := range [][]*Parser{user, builtin} {
		for _, p := range set {
			if ev, ok := p.Parse(line, now); ok {
				c, _ := r.counters.LoadOrStore(p.ID, &counter{})
				c.(*counter).n.Add(1)
				c.(*counter).last.Store(now.Unix())
				return ev, p, true
			}
		}
	}
	return store.Event{}, nil, false
}

// Info is a parser plus how much it has parsed since start.
type Info struct {
	Parser
	Hits int64     `json:"hits"`
	Last time.Time `json:"last,omitempty"`
}

// List returns user parsers first, then built-ins.
func (r *Registry) List() []Info {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []Info
	for _, set := range [][]*Parser{r.user, r.builtin} {
		for _, p := range set {
			in := Info{Parser: *p}
			if c, ok := r.counters.Load(p.ID); ok {
				in.Hits = c.(*counter).n.Load()
				if s := c.(*counter).last.Load(); s > 0 {
					in.Last = time.Unix(s, 0).UTC()
				}
			}
			out = append(out, in)
		}
	}
	return out
}

// TestResult is how one sample line reads under a candidate parser.
type TestResult struct {
	Line    string            `json:"line"`
	Matched bool              `json:"matched"`
	Time    time.Time         `json:"time,omitempty"`
	Host    string            `json:"host,omitempty"`
	Level   string            `json:"level,omitempty"`
	Msg     string            `json:"msg,omitempty"`
	Fields  map[string]string `json:"fields,omitempty"`
}

// Test runs a candidate parser over sample lines without installing it.
func Test(p Parser, lines []string, now time.Time) ([]TestResult, error) {
	if err := p.Compile(); err != nil {
		return nil, err
	}
	out := make([]TestResult, 0, len(lines))
	for _, l := range lines {
		if len(out) >= 200 {
			break
		}
		r := TestResult{Line: l}
		if ev, ok := p.Parse(l, now); ok {
			r.Matched, r.Time, r.Host, r.Level, r.Msg = true, ev.Time, ev.Host, ev.Level, ev.Msg
			r.Fields = ev.Fields
			delete(r.Fields, "parser")
		}
		out = append(out, r)
	}
	return out, nil
}
