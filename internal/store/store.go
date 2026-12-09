// Package store is Tracewire's event log. Production uses ClickHouse (the "logs"
// database); Memory is a test double with identical semantics.
package store

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Event is a single log record. Fields holds free-form key/values.
type Event struct {
	ID     uint64            `json:"id,string"` // string on the wire: IDs exceed 2^53, which JavaScript cannot represent
	Time   time.Time         `json:"time"`
	Source string            `json:"source"`
	Host   string            `json:"host,omitempty"`
	Level  string            `json:"level,omitempty"`
	Msg    string            `json:"msg"`
	Fields map[string]string `json:"fields,omitempty"`
}

// Get resolves a field name, including the built-in ones.
func (e *Event) Get(name string) string {
	switch name {
	case "source":
		return e.Source
	case "host":
		return e.Host
	case "level":
		return e.Level
	case "msg":
		return e.Msg
	}
	return e.Fields[name]
}

// Query is a compiled hunt expression. Match is used by the streaming detection
// engine and the memory store; SQL by ClickHouse.
type Query interface {
	Match(*Event) bool
	SQL(b *SQLBuilder) string
}

// SQLBuilder collects bound parameters while a Query renders itself to SQL, so user
// input is never concatenated into the statement.
type SQLBuilder struct {
	Params map[string]string
}

func NewSQLBuilder() *SQLBuilder { return &SQLBuilder{Params: map[string]string{}} }

// Param binds v and returns its placeholder.
func (b *SQLBuilder) Param(v string) string {
	name := fmt.Sprintf("p%d", len(b.Params))
	b.Params[name] = v
	return "{" + name + ":String}"
}

// Col returns the SQL expression for a field: a real column or a map lookup.
func (b *SQLBuilder) Col(field string) string {
	switch field {
	case "source", "host", "level", "msg":
		return field
	}
	return "fields[" + b.Param(field) + "]"
}

// Filter selects events for Search. A nil Query matches everything.
type Filter struct {
	Query Query
	Since time.Time
	Limit int
}

// Store is the event log.
type Store interface {
	Append(Event) (*Event, error)
	// AppendBatch stores many events (offline imports); the result is in time order.
	AppendBatch([]Event) ([]*Event, error)
	// Search returns matching events newest-first.
	Search(ctx context.Context, f Filter) ([]*Event, error)
	Count(ctx context.Context) (int64, error)
	Analytics
	// Sync returns once everything appended so far is durably stored.
	Sync() error
	Close() error
}

var idSeq atomic.Uint64

// NewID returns a time-ordered, process-unique 63-bit ID (ms timestamp + counter),
// stable across restarts without coordination.
func NewID() uint64 {
	return uint64(time.Now().UnixMilli())<<20 | (idSeq.Add(1) & 0xFFFFF)
}

// ---- Memory ----

// Memory is an in-process Store used by tests and tools.
type Memory struct {
	mu     sync.RWMutex
	events []*Event
}

func NewMemory() *Memory { return &Memory{} }

func (m *Memory) Append(e Event) (*Event, error) {
	r, err := m.AppendBatch([]Event{e})
	if err != nil {
		return nil, err
	}
	return r[0], nil
}

func (m *Memory) AppendBatch(batch []Event) ([]*Event, error) {
	sort.SliceStable(batch, func(i, j int) bool { return batch[i].Time.Before(batch[j].Time) })
	out := make([]*Event, 0, len(batch))
	for i := range batch {
		ev := batch[i]
		if ev.Time.IsZero() {
			ev.Time = time.Now()
		}
		ev.Time = ev.Time.UTC()
		ev.ID = NewID()
		out = append(out, &ev)
	}
	m.mu.Lock()
	m.events = append(m.events, out...)
	sort.SliceStable(m.events, func(i, j int) bool { return m.events[i].Time.Before(m.events[j].Time) })
	m.mu.Unlock()
	return out, nil
}

func (m *Memory) Search(_ context.Context, f Filter) ([]*Event, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	out := []*Event{}
	for i := len(m.events) - 1; i >= 0 && len(out) < limit; i-- {
		e := m.events[i]
		if !f.Since.IsZero() && e.Time.Before(f.Since) {
			break
		}
		if f.Query == nil || f.Query.Match(e) {
			out = append(out, e)
		}
	}
	return out, nil
}

func (m *Memory) Count(context.Context) (int64, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return int64(len(m.events)), nil
}

func (m *Memory) Sync() error  { return nil }
func (m *Memory) Close() error { return nil }
