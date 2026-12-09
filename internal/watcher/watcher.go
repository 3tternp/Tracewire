// Package watcher ingests log files dropped on a network share (native SMB) or any
// directory path (UNC, mounted CIFS/NFS, local), and removes each source file once
// its events are safely stored.
//
// Safety rules for deletion — a file is removed only when ALL hold:
//  1. every result for the file parsed without error and produced events,
//  2. every byte of the file was consumed (so nothing was silently left unread),
//  3. the events were flushed to disk (fsync) and an audit-journal record was written,
//  4. the file looked stable: unchanged for MinAge and its size matched what was read.
//
// Anything else leaves the file in place and retries later (with back-off).
package watcher

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/3tternp/tracewire/internal/importer"
)

// IngestFunc parses and stores one file's content.
type IngestFunc func(name string, r io.Reader) ([]importer.Result, error)

type Config struct {
	Label       string             // human-readable name used in logs
	Open        func() (FS, error) // called per scan so dropped connections self-heal
	Ingest      IngestFunc
	Sync        func() error // make stored events durable before deleting sources
	Interval    time.Duration
	MinAge      time.Duration
	Delete      bool
	Recursive   bool
	Patterns    []string // globs on the base name; empty = everything not temp-like
	MaxBytes    int64
	Retry       time.Duration
	JournalPath string
	Logf        func(format string, args ...any)
	Now         func() time.Time
}

// JournalEntry is one audit record, written before any deletion.
type JournalEntry struct {
	Time    time.Time `json:"time"`
	Target  string    `json:"target"`
	File    string    `json:"file"`
	Size    int64     `json:"size"`
	MTime   time.Time `json:"mtime"`
	SHA256  string    `json:"sha256"`
	Events  int       `json:"events"`
	Formats []string  `json:"formats"`
	Deleted bool      `json:"deleted"`
	Note    string    `json:"note,omitempty"`
}

// Status is a snapshot for the API/UI.
type Status struct {
	Target    string    `json:"target"`
	LastScan  time.Time `json:"last_scan"`
	LastError string    `json:"last_error,omitempty"`
	Seen      int       `json:"seen"`
	Ingested  int       `json:"ingested"`
	Deleted   int       `json:"deleted"`
	Failed    int       `json:"failed"`
	Waiting   int       `json:"waiting"`
	Events    int       `json:"events"`
	DeleteOn  bool      `json:"delete_after_ingest"`
	Recent    []string  `json:"recent"`
}

type Watcher struct {
	cfg    Config
	mu     sync.Mutex
	st     Status
	done   map[string]bool      // ingested but not removed: never ingest twice
	failed map[string]time.Time // key -> next retry
}

func New(cfg Config) (*Watcher, error) {
	if cfg.Open == nil || cfg.Ingest == nil {
		return nil, fmt.Errorf("watcher needs Open and Ingest")
	}
	if cfg.Interval <= 0 {
		cfg.Interval = 30 * time.Second
	}
	if cfg.MinAge < 0 {
		cfg.MinAge = 0
	}
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = 1 << 30
	}
	if cfg.Retry <= 0 {
		cfg.Retry = 5 * time.Minute
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	w := &Watcher{cfg: cfg, done: map[string]bool{}, failed: map[string]time.Time{}}
	w.st.DeleteOn = cfg.Delete
	if cfg.JournalPath != "" {
		w.loadJournal()
	}
	return w, nil
}

func key(name string, size int64, mt time.Time) string {
	return fmt.Sprintf("%s|%d|%d", name, size, mt.UnixNano())
}

func (w *Watcher) loadJournal() {
	f, err := os.Open(w.cfg.JournalPath)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 4<<20)
	for sc.Scan() {
		var e JournalEntry
		if json.Unmarshal(sc.Bytes(), &e) == nil && !e.Deleted {
			w.done[key(e.File, e.Size, e.MTime)] = true
		}
	}
}

func (w *Watcher) journal(e JournalEntry) error {
	if w.cfg.JournalPath == "" {
		return nil
	}
	f, err := os.OpenFile(w.cfg.JournalPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	b, _ := json.Marshal(e)
	if _, err := f.Write(append(b, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

// Status returns a copy of the current counters.
func (w *Watcher) Status() Status {
	w.mu.Lock()
	defer w.mu.Unlock()
	s := w.st
	s.Recent = append([]string(nil), s.Recent...)
	return s
}

func (w *Watcher) note(format string, args ...any) {
	line := w.cfg.Now().UTC().Format("15:04:05 ") + fmt.Sprintf(format, args...)
	w.mu.Lock()
	w.st.Recent = append(w.st.Recent, line)
	if len(w.st.Recent) > 20 {
		w.st.Recent = w.st.Recent[len(w.st.Recent)-20:]
	}
	w.mu.Unlock()
	w.cfg.Logf("%s", fmt.Sprintf(format, args...))
}

// Run scans on an interval until ctx is cancelled.
func (w *Watcher) Run(ctx context.Context) {
	for {
		if err := w.ScanOnce(ctx); err != nil {
			w.mu.Lock()
			w.st.LastError = err.Error()
			w.mu.Unlock()
			w.cfg.Logf("scan failed: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(w.cfg.Interval):
		}
	}
}

func tempLike(base string) bool {
	l := strings.ToLower(base)
	return strings.HasPrefix(base, ".") || strings.HasPrefix(base, "~$") || strings.HasSuffix(l, ".tmp") || strings.HasSuffix(l, ".part") || strings.HasSuffix(l, ".partial") || strings.HasSuffix(l, ".crdownload") || strings.HasSuffix(l, ".filepart") || strings.HasSuffix(l, "~")
}

func (w *Watcher) matches(base string) bool {
	if tempLike(base) {
		return false
	}
	if len(w.cfg.Patterns) == 0 {
		return true
	}
	for _, p := range w.cfg.Patterns {
		if ok, _ := path.Match(strings.ToLower(p), strings.ToLower(base)); ok {
			return true
		}
	}
	return false
}

type candidate struct {
	name string
	info fs.FileInfo
}

func (w *Watcher) list(fsys FS, dir string, out *[]candidate) error {
	ents, err := fsys.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, fi := range ents {
		name := path.Join(dir, fi.Name())
		if dir == "" || dir == "." {
			name = fi.Name()
		}
		switch {
		case fi.IsDir():
			if w.cfg.Recursive && !tempLike(fi.Name()) {
				if err := w.list(fsys, name, out); err != nil {
					w.cfg.Logf("skip dir %s: %v", name, err)
				}
			}
		case fi.Mode().IsRegular() && w.matches(fi.Name()):
			*out = append(*out, candidate{name, fi})
		}
	}
	return nil
}

// ScanOnce performs one pass over the share.
func (w *Watcher) ScanOnce(ctx context.Context) error {
	fsys, err := w.cfg.Open()
	if err != nil {
		return err
	}
	defer fsys.Close()
	w.mu.Lock()
	w.st.Target = fsys.Describe()
	w.st.LastError = ""
	w.mu.Unlock()

	var files []candidate
	if err := w.list(fsys, "", &files); err != nil {
		return err
	}
	seen, waiting := len(files), 0
	now := w.cfg.Now()
	for _, c := range files {
		if ctx.Err() != nil {
			break
		}
		k := key(c.name, c.info.Size(), c.info.ModTime())
		w.mu.Lock()
		skip := w.done[k]
		retryAt, failed := w.failed[k]
		w.mu.Unlock()
		if skip || (failed && now.Before(retryAt)) {
			continue
		}
		if now.Sub(c.info.ModTime()) < w.cfg.MinAge {
			waiting++ // possibly still being written
			continue
		}
		w.handle(fsys, c, k)
	}
	w.mu.Lock()
	w.st.LastScan, w.st.Seen, w.st.Waiting = w.cfg.Now(), seen, waiting
	w.mu.Unlock()
	return nil
}

type countHash struct {
	r io.Reader
	n int64
	h interface {
		io.Writer
		Sum([]byte) []byte
	}
}

func (c *countHash) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.n += int64(n)
		c.h.Write(p[:n])
	}
	return n, err
}

func (w *Watcher) fail(k, name string, err error) {
	w.mu.Lock()
	w.failed[k] = w.cfg.Now().Add(w.cfg.Retry)
	w.st.Failed++
	w.mu.Unlock()
	w.note("FAILED %s: %v (file kept, retry in %s)", name, err, w.cfg.Retry)
}

func (w *Watcher) handle(fsys FS, c candidate, k string) {
	if c.info.Size() > w.cfg.MaxBytes {
		w.fail(k, c.name, fmt.Errorf("size %d exceeds limit %d", c.info.Size(), w.cfg.MaxBytes))
		return
	}
	rc, err := fsys.Open(c.name)
	if err != nil {
		w.fail(k, c.name, err)
		return
	}
	defer rc.Close()
	ch := &countHash{r: rc, h: sha256.New()}
	results, err := w.cfg.Ingest(c.name, ch)
	if err != nil {
		w.fail(k, c.name, err)
		return
	}
	io.Copy(io.Discard, ch) // consume any tail the parser did not read
	events, formats := 0, []string{}
	for _, r := range results {
		if r.Error != "" {
			w.fail(k, c.name, fmt.Errorf("%s: %s", r.File, r.Error))
			return
		}
		events += r.Events
		formats = append(formats, r.Format)
	}
	if events == 0 {
		w.fail(k, c.name, fmt.Errorf("no events could be parsed"))
		return
	}
	if ch.n != c.info.Size() {
		w.fail(k, c.name, fmt.Errorf("read %d bytes but listing said %d (file changed while reading)", ch.n, c.info.Size()))
		return
	}
	if w.cfg.Sync != nil {
		if err := w.cfg.Sync(); err != nil {
			w.fail(k, c.name, fmt.Errorf("flush: %w", err))
			return
		}
	}
	entry := JournalEntry{Time: w.cfg.Now().UTC(), Target: fsys.Describe(), File: c.name, Size: c.info.Size(), MTime: c.info.ModTime(), SHA256: hex.EncodeToString(ch.h.Sum(nil)), Events: events, Formats: formats}
	if err := w.journal(entry); err != nil {
		w.fail(k, c.name, fmt.Errorf("audit journal: %w", err))
		return
	}
	w.mu.Lock()
	w.done[k] = true // from here on this exact file is never ingested again
	w.st.Ingested++
	w.st.Events += events
	w.mu.Unlock()

	if !w.cfg.Delete {
		w.note("ingested %s (%d events), kept on share", c.name, events)
		return
	}
	rc.Close()
	if err := fsys.Remove(c.name); err != nil {
		entry.Note = "delete failed: " + err.Error()
		w.journal(entry)
		w.note("ingested %s (%d events) but could NOT delete: %v", c.name, events, err)
		return
	}
	entry.Deleted = true
	w.journal(entry)
	w.mu.Lock()
	delete(w.done, k)
	w.st.Deleted++
	w.mu.Unlock()
	w.note("ingested %s (%d events) and removed from share", c.name, events)
}
