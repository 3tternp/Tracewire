package store

import (
	"testing"
	"time"
)

func TestPersistReloadPurge(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	s.Append(Event{Msg: "now"})
	s.Append(Event{Msg: "old", Time: time.Now().UTC().AddDate(0, 0, -40)})
	s.Close()

	s2, err := Open(dir)
	if err != nil || s2.Len() != 2 {
		t.Fatalf("reload: err=%v len=%d", err, s2.Len())
	}
	e, _ := s2.Append(Event{Msg: "third"})
	if e.ID != 3 {
		t.Fatalf("ID continuity broken: %d", e.ID)
	}
	if removed := s2.Purge(30); removed != 1 || s2.Len() != 2 {
		t.Fatalf("purge removed=%d len=%d", removed, s2.Len())
	}
}
