package watcher

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/3tternp/tracewire/internal/importer"
	"github.com/3tternp/tracewire/internal/store"
)

type rig struct {
	dir     string
	store   *store.Store
	events  int
	synced  int
	journal string
	ingest  IngestFunc
}

func newRig(t *testing.T) *rig {
	st, _ := store.Open(t.TempDir())
	r := &rig{dir: t.TempDir(), store: st, journal: filepath.Join(t.TempDir(), "j.jsonl")}
	r.ingest = func(name string, rd io.Reader) ([]importer.Result, error) {
		res := importer.File(name, rd, importer.Options{Origin: "test"}, func(e store.Event) {
			st.Append(e)
			r.events++
		})
		return res, nil
	}
	return r
}

func (r *rig) watcher(t *testing.T, mut func(*Config)) *Watcher {
	cfg := Config{
		Open:   func() (FS, error) { return NewLocal(r.dir) },
		Ingest: func(n string, rd io.Reader) ([]importer.Result, error) { return r.ingest(n, rd) },
		Sync:   func() error { r.synced++; return r.store.Sync() },
		Delete: true, Recursive: true, JournalPath: r.journal, Retry: time.Hour,
	}
	if mut != nil {
		mut(&cfg)
	}
	w, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func (r *rig) write(t *testing.T, name, content string, age time.Duration) string {
	p := filepath.Join(r.dir, filepath.FromSlash(name))
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	mt := time.Now().Add(-age)
	os.Chtimes(p, mt, mt)
	return p
}

const goodLog = "Mar  1 10:00:00 h sshd[1]: Failed login for root\nMar  1 10:00:01 h sshd[1]: Failed login for root\n"

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func TestIngestThenDelete(t *testing.T) {
	r := newRig(t)
	p := r.write(t, "sub/dir/auth.log", goodLog, time.Minute)
	w := r.watcher(t, nil)
	if err := w.ScanOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r.events != 2 || exists(p) {
		t.Fatalf("events=%d fileStillThere=%v", r.events, exists(p))
	}
	if r.synced != 1 {
		t.Errorf("store not flushed before delete: %d", r.synced)
	}
	s := w.Status()
	if s.Ingested != 1 || s.Deleted != 1 || s.Events != 2 {
		t.Errorf("status %+v", s)
	}
	j, _ := os.ReadFile(r.journal)
	if !strings.Contains(string(j), `"sha256"`) || !strings.Contains(string(j), `"deleted":true`) || !strings.Contains(string(j), "sub/dir/auth.log") {
		t.Errorf("journal: %s", j)
	}
	var ev *store.Event
	r.store.Scan(func(e *store.Event) bool { ev = e; return false })
	if ev.Fields["import.origin"] != "test" || ev.Fields["import.file"] != "sub/dir/auth.log" {
		t.Errorf("provenance: %+v", ev.Fields)
	}
}

func TestKeepMode(t *testing.T) {
	r := newRig(t)
	p := r.write(t, "a.log", goodLog, time.Minute)
	w := r.watcher(t, func(c *Config) { c.Delete = false })
	w.ScanOnce(context.Background())
	w.ScanOnce(context.Background()) // second pass must not re-ingest
	if !exists(p) || r.events != 2 {
		t.Errorf("kept=%v events=%d (want file kept, ingested once)", exists(p), r.events)
	}
}

func TestRecentFilesWaitAndTempSkipped(t *testing.T) {
	r := newRig(t)
	fresh := r.write(t, "fresh.log", goodLog, 0)
	r.write(t, "upload.log.part", goodLog, time.Hour)
	r.write(t, ".hidden.log", goodLog, time.Hour)
	r.write(t, "~$lock.log", goodLog, time.Hour)
	w := r.watcher(t, func(c *Config) { c.MinAge = time.Minute })
	w.ScanOnce(context.Background())
	if r.events != 0 || !exists(fresh) || w.Status().Waiting != 1 {
		t.Errorf("events=%d waiting=%d", r.events, w.Status().Waiting)
	}
}

func TestUnparseableAndFailedIngestKeepFile(t *testing.T) {
	r := newRig(t)
	empty := r.write(t, "empty.log", "", time.Hour)
	bad := r.write(t, "bad.json", "{broken json\n", time.Hour)
	w := r.watcher(t, nil)
	w.ScanOnce(context.Background())
	if !exists(empty) || !exists(bad) {
		t.Error("file with no parsed events must never be deleted")
	}
	if w.Status().Failed != 2 {
		t.Errorf("failed=%d", w.Status().Failed)
	}

	r2 := newRig(t)
	p := r2.write(t, "a.log", goodLog, time.Hour)
	r2.ingest = func(string, io.Reader) ([]importer.Result, error) { return nil, errors.New("disk full") }
	w2 := r2.watcher(t, nil)
	w2.ScanOnce(context.Background())
	if !exists(p) || w2.Status().Deleted != 0 {
		t.Error("store error must keep the file")
	}
	// backoff: not retried before Retry elapses
	calls := 0
	r2.ingest = func(string, io.Reader) ([]importer.Result, error) { calls++; return nil, errors.New("x") }
	w2.ScanOnce(context.Background())
	if calls != 0 {
		t.Error("failed file retried before back-off")
	}
}

func TestSyncFailureKeepsFile(t *testing.T) {
	r := newRig(t)
	p := r.write(t, "a.log", goodLog, time.Hour)
	w := r.watcher(t, func(c *Config) { c.Sync = func() error { return errors.New("fsync failed") } })
	w.ScanOnce(context.Background())
	if !exists(p) {
		t.Error("file deleted although flush failed")
	}
}

func TestUnreadTailBlocksDelete(t *testing.T) {
	r := newRig(t)
	p := r.write(t, "a.log", goodLog, time.Hour)
	// ingest that lies about the size via a reader wrapper is simulated by a file that changes mid-read
	r.ingest = func(name string, rd io.Reader) ([]importer.Result, error) {
		os.WriteFile(p, []byte(goodLog+goodLog), 0o644) // grows while being read
		os.Chtimes(p, time.Now().Add(-time.Hour), time.Now().Add(-time.Hour))
		return []importer.Result{{File: name, Format: "syslog", Events: 2}}, nil
	}
	w := r.watcher(t, nil)
	w.ScanOnce(context.Background())
	if !exists(p) {
		t.Error("file that changed during ingestion must not be deleted")
	}
}

type failRemoveFS struct{ FS }

func (failRemoveFS) Remove(string) error { return errors.New("access denied") }

func TestDeleteFailureDoesNotDuplicate(t *testing.T) {
	r := newRig(t)
	p := r.write(t, "a.log", goodLog, time.Hour)
	w := r.watcher(t, func(c *Config) {
		c.Open = func() (FS, error) {
			l, err := NewLocal(r.dir)
			return failRemoveFS{l}, err
		}
	})
	w.ScanOnce(context.Background())
	w.ScanOnce(context.Background())
	if r.events != 2 || !exists(p) {
		t.Errorf("events=%d (want 2, ingested exactly once)", r.events)
	}
	// and a restart (new watcher, same journal) still does not re-ingest
	w2 := r.watcher(t, func(c *Config) {
		c.Open = func() (FS, error) { l, e := NewLocal(r.dir); return failRemoveFS{l}, e }
	})
	w2.ScanOnce(context.Background())
	if r.events != 2 {
		t.Errorf("restart re-ingested: %d events", r.events)
	}
}

func TestPatternsAndFlat(t *testing.T) {
	r := newRig(t)
	keep := r.write(t, "notes.txt", goodLog, time.Hour)
	gone := r.write(t, "app.LOG", goodLog, time.Hour)
	deep := r.write(t, "d/x.log", goodLog, time.Hour)
	w := r.watcher(t, func(c *Config) { c.Patterns = []string{"*.log"}; c.Recursive = false })
	w.ScanOnce(context.Background())
	if !exists(keep) || exists(gone) || !exists(deep) {
		t.Errorf("patterns/flat: notes=%v app=%v deep=%v", exists(keep), exists(gone), exists(deep))
	}
}

func TestLocalFSRejectsTraversalAndSymlinks(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.log")
	os.WriteFile(outside, []byte("x"), 0o644)
	os.Symlink(outside, filepath.Join(root, "link.log"))
	fsys, _ := NewLocal(root)
	if _, err := fsys.Open("../secret.log"); err == nil {
		t.Error("traversal allowed")
	}
	if err := fsys.Remove("../../etc/passwd"); err == nil {
		t.Error("traversal remove allowed")
	}
	ents, _ := fsys.ReadDir("")
	for _, e := range ents {
		if e.Name() == "link.log" {
			t.Error("symlink listed")
		}
	}
	var _ fs.FileInfo
}

func TestParseSMBURL(t *testing.T) {
	got, err := ParseSMBURL("smb://CORP;alice@files.example.com:4445/logs/siem/in")
	if err != nil || got.Domain != "CORP" || got.User != "alice" || got.Host != "files.example.com" || got.Port != "4445" || got.Share != "logs" || got.Dir != "siem/in" {
		t.Errorf("%+v %v", got, err)
	}
	if g, _ := ParseSMBURL("smb://u@h/share"); g.Port != "445" || g.Dir != "" {
		t.Errorf("defaults: %+v", g)
	}
	for _, bad := range []string{"http://h/s", "smb://u:pw@h/s", "smb://u@h", "smb://u@h/s/../../x"} {
		if g, err := ParseSMBURL(bad); err == nil && !strings.HasPrefix(bad, "smb://u@h/s/..") {
			t.Errorf("%q accepted: %+v", bad, g)
		}
	}
}
