package store

import (
	"context"
	"testing"
	"time"
)

func TestMemoryOrderingAndSearch(t *testing.T) {
	m := NewMemory()
	now := time.Now()
	m.Append(Event{Msg: "newest", Time: now})
	m.AppendBatch([]Event{{Msg: "old", Time: now.Add(-48 * time.Hour)}, {Msg: "mid", Time: now.Add(-time.Hour)}})
	got, _ := m.Search(context.Background(), Filter{Limit: 10})
	if len(got) != 3 || got[0].Msg != "newest" || got[1].Msg != "mid" || got[2].Msg != "old" {
		t.Fatalf("order: %+v", got)
	}
	got, _ = m.Search(context.Background(), Filter{Since: now.Add(-2 * time.Hour)})
	if len(got) != 2 {
		t.Fatalf("since: %d", len(got))
	}
	if n, _ := m.Count(context.Background()); n != 3 {
		t.Fatal(n)
	}
}

func TestNewIDMonotonic(t *testing.T) {
	prev := NewID()
	for i := 0; i < 1000; i++ {
		id := NewID()
		if id <= prev {
			t.Fatalf("not increasing: %d <= %d", id, prev)
		}
		prev = id
	}
}
