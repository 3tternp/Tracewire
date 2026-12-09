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
	cur    *os.File
	curDay string
}

// Open loads existing segments from dir (created if missing).
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, nextID: 1}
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

// Append assigns an ID, persists and indexes the event.
func (s *Store) Append(e Event) (*Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	e.ID = s.nextID
	s.nextID++
	day := e.Time.UTC().Format("2006-01-02")
	if s.cur == nil || day != s.curDay {
		if s.cur != nil {
			s.cur.Close()
		}
		f, err := os.OpenFile(filepath.Join(s.dir, fmt.Sprintf("events-%s.jsonl", day)), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return nil, err
		}
		s.cur, s.curDay = f, day
	}
	b, _ := json.Marshal(e)
	if _, err := s.cur.Write(append(b, '\n')); err != nil {
		return nil, err
	}
	s.events = append(s.events, &e)
	return &e, nil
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
	if s.cur != nil {
		return s.cur.Close()
	}
	return nil
}
