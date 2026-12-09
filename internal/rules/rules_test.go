package rules

import (
	"encoding/json"
	"strings"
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

type memAlerts struct {
	saved map[string]Alert
	order []string
}

func (m *memAlerts) Save(a *Alert) error {
	if m.saved == nil {
		m.saved = map[string]Alert{}
	}
	if _, ok := m.saved[a.ID]; !ok {
		m.order = append(m.order, a.ID)
	}
	m.saved[a.ID] = *a
	return nil
}

func (m *memAlerts) Load() ([]*Alert, error) {
	var out []*Alert
	for _, id := range m.order {
		a := m.saved[id]
		out = append(out, &a)
	}
	return out, nil
}

func TestAlertStoreAcrossRestart(t *testing.T) {
	st := &memAlerts{}
	e := New()
	if err := e.UseStore(st); err != nil {
		t.Fatal(err)
	}
	_ = e.SetRules([]*Rule{{ID: "s", Name: "n", Query: "host=a"}})
	a := e.Evaluate(&store.Event{ID: 1, Time: time.Now(), Host: "a"})
	e.Evaluate(&store.Event{ID: 2, Time: time.Now(), Host: "a"})
	e.SetStatus(a[0].ID, "closed")

	e2 := New()
	if err := e2.UseStore(st); err != nil {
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

func TestRuleCRUDAndDisable(t *testing.T) {
	e := New()
	_ = e.SetRules([]*Rule{{ID: "a", Query: "host=a"}})
	if err := e.SetRule(&Rule{ID: "b", Query: "host=b"}); err != nil || len(e.Rules()) != 2 {
		t.Fatal("add failed")
	}
	if err := e.SetRule(&Rule{ID: "a", Query: "host=zzz"}); err != nil || len(e.Rules()) != 2 {
		t.Fatal("replace failed")
	}
	if err := e.SetRule(&Rule{ID: "c", Query: "bad AND"}); err == nil {
		t.Fatal("invalid rule accepted")
	}
	if n := len(e.Evaluate(&store.Event{ID: 1, Time: time.Now(), Host: "b"})); n != 1 {
		t.Fatalf("fired %d", n)
	}
	_ = e.SetRule(&Rule{ID: "b", Query: "host=b", Disabled: true})
	if n := len(e.Evaluate(&store.Event{ID: 2, Time: time.Now(), Host: "b"})); n != 0 {
		t.Fatal("disabled rule fired")
	}
	if !e.DeleteRule("b") || e.DeleteRule("nope") || len(e.Rules()) != 1 {
		t.Fatal("delete")
	}
}

func TestCorrelationSequence(t *testing.T) {
	e := New()
	err := e.SetRules([]*Rule{{ID: "bf-then-ok", Name: "Brute force then success", Severity: "critical", GroupBy: "src_ip", WindowSec: 120,
		Steps: []Step{{Name: "failures", Query: `msg~"failed login"`, Min: 3}, {Name: "success", Query: `msg~"accepted"`}}}})
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	ev := func(sec int, msg, ip string) *store.Event {
		return &store.Event{ID: uint64(sec + 1), Time: base.Add(time.Duration(sec) * time.Second), Msg: msg, Fields: map[string]string{"src_ip": ip}}
	}
	feed := func(evs ...*store.Event) (n int) {
		for _, x := range evs {
			n += len(e.Evaluate(x))
		}
		return
	}
	// success without failures does nothing; two failures are not enough
	if feed(ev(0, "Accepted password", "1.1.1.1"), ev(1, "failed login", "1.1.1.1"), ev(2, "failed login", "1.1.1.1"), ev(3, "Accepted", "1.1.1.1")) != 0 {
		t.Fatal("fired too early")
	}
	// third failure completes step 1; success from ANOTHER ip must not complete it
	if feed(ev(4, "failed login", "1.1.1.1"), ev(5, "Accepted", "2.2.2.2")) != 0 {
		t.Fatal("correlated across different sources")
	}
	if n := feed(ev(6, "Accepted", "1.1.1.1")); n != 1 {
		t.Fatalf("expected 1 alert, got %d", n)
	}
	a := e.Alerts()[0]
	if a.Group != "1.1.1.1" || a.Count != 4 || a.Severity != "critical" {
		t.Fatalf("alert: %+v", a)
	}
	// the chain must restart, not re-fire on the next success
	if feed(ev(7, "Accepted", "1.1.1.1")) != 0 {
		t.Fatal("re-fired without new failures")
	}
	// stale chain: failures, then success after the window
	if feed(ev(300, "failed login", "3.3.3.3"), ev(301, "failed login", "3.3.3.3"), ev(302, "failed login", "3.3.3.3"), ev(500, "Accepted", "3.3.3.3")) != 0 {
		t.Fatal("fired after the window expired")
	}
	if err := e.SetRules([]*Rule{{ID: "x", Steps: []Step{{Query: "a=b"}}}}); err == nil {
		t.Fatal("single-step correlation accepted")
	}
	if err := e.SetRules([]*Rule{{ID: "x", Steps: []Step{{Query: "a=b"}, {Query: "c=d AND"}}}}); err == nil {
		t.Fatal("invalid step query accepted")
	}
}

func TestAlertJSONKeepsLargeIDsExact(t *testing.T) {
	big := uint64(1884123707801075701) // > 2^53: a JSON number would be rounded by JavaScript
	b, err := json.Marshal(&Alert{ID: "A-1", EventIDs: []uint64{big}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"event_ids":["1884123707801075701"]`) {
		t.Fatalf("event ids must be strings: %s", b)
	}
}
