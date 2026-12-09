package rules

import (
	"testing"
	"time"

	"github.com/3tternp/tracewire/internal/store"
)

func TestThresholdFiresOncePerWindow(t *testing.T) {
	e := New()
	if err := e.SetRules([]*Rule{{ID: "r", Name: "bf", Query: `msg~"failed"`, Threshold: 3, WindowSec: 60, GroupBy: "ip"}}); err != nil {
		t.Fatal(err)
	}
	base := time.Now()
	fired := 0
	for i := 0; i < 5; i++ {
		ev := &store.Event{ID: uint64(i + 1), Time: base.Add(time.Duration(i) * time.Second), Msg: "failed", Fields: map[string]string{"ip": "1.1.1.1"}}
		fired += len(e.Evaluate(ev))
	}
	if fired != 1 {
		t.Fatalf("fired %d alerts, want 1 (cooldown)", fired)
	}
	// a different group is tracked independently
	for i := 0; i < 3; i++ {
		ev := &store.Event{ID: uint64(10 + i), Time: base.Add(time.Duration(i) * time.Second), Msg: "failed", Fields: map[string]string{"ip": "2.2.2.2"}}
		fired += len(e.Evaluate(ev))
	}
	if fired != 2 {
		t.Fatalf("fired %d, want 2 after second group", fired)
	}
}

func TestWindowExpiry(t *testing.T) {
	e := New()
	_ = e.SetRules([]*Rule{{ID: "r", Query: "x", Threshold: 2, WindowSec: 10}})
	base := time.Now()
	e.Evaluate(&store.Event{ID: 1, Time: base, Msg: "x"})
	if n := len(e.Evaluate(&store.Event{ID: 2, Time: base.Add(30 * time.Second), Msg: "x"})); n != 0 {
		t.Fatalf("expired hit counted: %d alerts", n)
	}
}

func TestSimpleRuleAndStatus(t *testing.T) {
	e := New()
	_ = e.SetRules([]*Rule{{ID: "s", Name: "n", Query: "host=a"}})
	a := e.Evaluate(&store.Event{ID: 1, Time: time.Now(), Host: "a"})
	if len(a) != 1 || !e.SetStatus(a[0].ID, "ack") || e.SetStatus("nope", "ack") {
		t.Fatal("alert/status behaviour wrong")
	}
}

func TestPersistAcrossRestart(t *testing.T) {
	path := t.TempDir() + "/alerts.jsonl"
	e := New()
	if err := e.Persist(path); err != nil {
		t.Fatal(err)
	}
	_ = e.SetRules([]*Rule{{ID: "s", Name: "n", Query: "host=a"}})
	a := e.Evaluate(&store.Event{ID: 1, Time: time.Now(), Host: "a"})
	e.Evaluate(&store.Event{ID: 2, Time: time.Now(), Host: "a"})
	e.SetStatus(a[0].ID, "closed")
	e.ClosePersist()

	e2 := New()
	if err := e2.Persist(path); err != nil {
		t.Fatal(err)
	}
	_ = e2.SetRules([]*Rule{{ID: "s", Name: "n", Query: "host=a"}})
	got := e2.Alerts()
	if len(got) != 2 || got[1].Status != "closed" || got[0].Status != "open" {
		t.Fatalf("reload: %+v", got)
	}
	if n := e2.Evaluate(&store.Event{ID: 3, Time: time.Now(), Host: "a"}); n[0].ID != "A-00003" {
		t.Errorf("sequence not restored: %s", n[0].ID)
	}
}
