// Package store is Tracewire's append-only event log.
//
// Events are written as JSON lines to day-segmented files and mirrored in an
// in-memory slice for fast scans. Retention drops whole segments.
package store

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Event is a single log record. Fields holds free-form key/values.
type Event struct {
	ID     uint64            `json:"id"`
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

type Store struct {
	mu     sync.RWMutex
	dir    string
	events []*Event
	nextID uint64
	files  map[string]*os.File // open segment handles by day
}

// Open loads existing segments from dir (created if missing).
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, nextID: 1, files: map[string]*os.File{}}
	files, _ := filepath.Glob(filepath.Join(dir, "events-*.jsonl"))
	sort.Strings(files)
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			return nil, err
		}
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 1<<20), 8<<20)
		for sc.Scan() {
			var e Event
			if json.Unmarshal(sc.Bytes(), &e) == nil {
				ev := e
				s.events = append(s.events, &ev)
				if e.ID >= s.nextID {
					s.nextID = e.ID + 1
				}
			}
		}
		fh.Close()
	}
	return s, nil
}

func (s *Store) segment(day string) (*os.File, error) {
	if f, ok := s.files[day]; ok {
		return f, nil
	}
	if len(s.files) >= 64 { // bound open handles during wide-ranging imports
		for d, f := range s.files {
			f.Close()
			delete(s.files, d)
		}
	}
	f, err := os.OpenFile(filepath.Join(s.dir, fmt.Sprintf("events-%s.jsonl", day)), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	s.files[day] = f
	return f, nil
}

func (s *Store) write(e *Event) error {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	e.Time = e.Time.UTC()
	e.ID = s.nextID
	s.nextID++
	f, err := s.segment(e.Time.Format("2006-01-02"))
	if err != nil {
		return err
	}
	b, _ := json.Marshal(e)
	_, err = f.Write(append(b, '\n'))
	return err
}

// Append assigns an ID, persists and indexes the event, keeping time order.
func (s *Store) Append(e Event) (*Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.write(&e); err != nil {
		return nil, err
	}
	ev := e
	n := len(s.events)
	if n == 0 || !ev.Time.Before(s.events[n-1].Time) {
		s.events = append(s.events, &ev)
	} else {
		i := sort.Search(n, func(i int) bool { return s.events[i].Time.After(ev.Time) })
		s.events = append(s.events, nil)
		copy(s.events[i+1:], s.events[i:])
		s.events[i] = &ev
	}
	return &ev, nil
}

// AppendBatch stores many events (e.g. an offline import), sorting by time once.
// The returned events are in time order.
func (s *Store) AppendBatch(batch []Event) ([]*Event, error) {
	sort.SliceStable(batch, func(i, j int) bool { return batch[i].Time.Before(batch[j].Time) })
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Event, 0, len(batch))
	for i := range batch {
		if err := s.write(&batch[i]); err != nil {
			return out, err
		}
		ev := batch[i]
		out = append(out, &ev)
	}
	s.events = append(s.events, out...)
	sort.SliceStable(s.events, func(i, j int) bool { return s.events[i].Time.Before(s.events[j].Time) })
	return out, nil
}

// Sync flushes all open segment files to stable storage.
func (s *Store) Sync() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var first error
	for _, f := range s.files {
		if err := f.Sync(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// Scan calls fn for each event newest-first until fn returns false.
func (s *Store) Scan(fn func(*Event) bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := len(s.events) - 1; i >= 0; i-- {
		if !fn(s.events[i]) {
			return
		}
	}
}

func (s *Store) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.events)
}

// Purge removes segments (and in-memory events) older than keep days.
func (s *Store) Purge(keepDays int) int {
	cutoff := time.Now().UTC().AddDate(0, 0, -keepDays).Format("2006-01-02")
	files, _ := filepath.Glob(filepath.Join(s.dir, "events-*.jsonl"))
	removed := 0
	for _, f := range files {
		day := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "events-"), ".jsonl")
		if day < cutoff {
			s.mu.Lock()
			if h, ok := s.files[day]; ok {
				h.Close()
				delete(s.files, day)
			}
			s.mu.Unlock()
			if os.Remove(f) == nil {
				removed++
			}
		}
	}
	s.mu.Lock()
	kept := s.events[:0]
	for _, e := range s.events {
		if e.Time.UTC().Format("2006-01-02") >= cutoff {
			kept = append(kept, e)
		}
	}
	s.events = kept
	s.mu.Unlock()
	return removed
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var first error
	for d, f := range s.files {
		if err := f.Close(); err != nil && first == nil {
			first = err
		}
		delete(s.files, d)
	}
	return first
}
