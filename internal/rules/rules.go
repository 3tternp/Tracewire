// Package rules evaluates detection rules against a live event stream.
//
// A rule is a hunt query plus an optional sliding-window threshold:
// "fire when >= Threshold matching events share the same GroupBy value
// within WindowSec seconds". Without a threshold, every match fires.
package rules

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/3tternp/tracewire/internal/query"
	"github.com/3tternp/tracewire/internal/store"
)

type Rule struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Severity  string   `json:"severity"` // low|medium|high|critical
	Query     string   `json:"query"`
	Threshold int      `json:"threshold,omitempty"`
	WindowSec int      `json:"window_sec,omitempty"`
	GroupBy   string   `json:"group_by,omitempty"`
	Tags      []string `json:"tags,omitempty"`
	Disabled  bool     `json:"disabled,omitempty"`

	// Steps turns the rule into a correlation (sequence) rule: the steps must be satisfied in
	// order by events sharing the same GroupBy value within WindowSec (default 300).
	// Query, Threshold are ignored for sequence rules.
	Steps []Step `json:"steps,omitempty"`

	q  *query.Query
	qs []*query.Query
}

// Step is one stage of a correlation rule: Min (default 1) events matching Query.
type Step struct {
	Name  string `json:"name,omitempty"`
	Query string `json:"query"`
	Min   int    `json:"min,omitempty"`
}

// seqState tracks how far one (rule, group) pair has progressed through its steps.
type seqState struct {
	stage, have int
	start       time.Time
	ids         []uint64
}

type Alert struct {
	ID       string    `json:"id"`
	RuleID   string    `json:"rule_id"`
	Name     string    `json:"name"`
	Severity string    `json:"severity"`
	Time     time.Time `json:"time"`
	Group    string    `json:"group,omitempty"`
	Count    int       `json:"count"`
	EventIDs []uint64  `json:"event_ids"`
	Tags     []string  `json:"tags,omitempty"`
	Status   string    `json:"status"` // open|ack|closed
}

// MarshalJSON emits event_ids as strings: they exceed 2^53, which JavaScript clients round.
func (a Alert) MarshalJSON() ([]byte, error) {
	type plain Alert
	ids := make([]string, len(a.EventIDs))
	for i, id := range a.EventIDs {
		ids[i] = strconv.FormatUint(id, 10)
	}
	return json.Marshal(struct {
		plain
		EventIDs []string `json:"event_ids"`
	}{plain(a), ids})
}

type Engine struct {
	mu      sync.Mutex
	rules   []*Rule
	windows map[string][]hit // key: ruleID|group
	seqs    map[string]*seqState
	cool    map[string]time.Time
	alerts  []*Alert
	seq     int
	OnAlert func(*Alert)

	store       AlertStore
	OnSaveError func(error)
}

type hit struct {
	t  time.Time
	id uint64
}

func New() *Engine {
	return &Engine{windows: map[string][]hit{}, seqs: map[string]*seqState{}, cool: map[string]time.Time{}}
}

// LoadDir loads every *.json rule file in dir; a file may hold one rule or an array.
func (e *Engine) LoadDir(dir string) error {
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	var all []*Rule
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		var many []*Rule
		if json.Unmarshal(b, &many) != nil {
			var one Rule
			if err := json.Unmarshal(b, &one); err != nil {
				return fmt.Errorf("%s: %w", f, err)
			}
			many = []*Rule{&one}
		}
		all = append(all, many...)
	}
	return e.SetRules(all)
}

func (e *Engine) SetRules(rs []*Rule) error {
	for _, r := range rs {
		if r.ID == "" {
			return fmt.Errorf("rule without id")
		}
		if r.Severity == "" {
			r.Severity = "medium"
		}
		if len(r.Steps) > 0 {
			if len(r.Steps) < 2 || len(r.Steps) > 6 {
				return fmt.Errorf("rule %s: a correlation rule needs 2 to 6 steps", r.ID)
			}
			r.qs = r.qs[:0]
			for i, st := range r.Steps {
				q, err := query.Parse(st.Query)
				if err != nil {
					return fmt.Errorf("rule %s step %d: %w", r.ID, i+1, err)
				}
				if st.Min < 0 || st.Min > 1000 {
					return fmt.Errorf("rule %s step %d: min must be between 1 and 1000", r.ID, i+1)
				}
				r.qs = append(r.qs, q)
			}
			r.q = nil
			continue
		}
		q, err := query.Parse(r.Query)
		if err != nil {
			return fmt.Errorf("rule %s: %w", r.ID, err)
		}
		r.q = q
		r.qs = nil
	}
	e.mu.Lock()
	e.rules = rs
	e.mu.Unlock()
	return nil
}

func (e *Engine) Rules() []*Rule {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]*Rule(nil), e.rules...)
}

// Evaluate feeds one event through all rules and returns any alerts it triggered.
func (e *Engine) Evaluate(ev *store.Event) []*Alert {
	e.mu.Lock()
	var fired []*Alert
	for _, r := range e.rules {
		if r.Disabled {
			continue
		}
		if len(r.qs) > 0 {
			if a := e.advanceSequence(r, ev); a != nil {
				fired = append(fired, a)
			}
			continue
		}
		if !r.q.Match(ev) {
			continue
		}
		group := ""
		if r.GroupBy != "" {
			group = ev.Get(r.GroupBy)
		}
		key := r.ID + "|" + group
		ids := []uint64{ev.ID}
		if r.Threshold > 1 {
			win := time.Duration(r.WindowSec) * time.Second
			if win <= 0 {
				win = time.Minute
			}
			hs := e.windows[key]
			cut := ev.Time.Add(-win)
			kept := hs[:0]
			for _, h := range hs {
				if h.t.After(cut) {
					kept = append(kept, h)
				}
			}
			kept = append(kept, hit{ev.Time, ev.ID})
			e.windows[key] = kept
			if len(kept) < r.Threshold {
				continue
			}
			if until, ok := e.cool[key]; ok && ev.Time.Before(until) {
				continue
			}
			e.cool[key] = ev.Time.Add(win)
			ids = ids[:0]
			for _, h := range kept {
				ids = append(ids, h.id)
			}
			delete(e.windows, key)
		}
		e.seq++
		a := &Alert{
			ID: fmt.Sprintf("A-%05d", e.seq), RuleID: r.ID, Name: r.Name, Severity: r.Severity,
			Time: ev.Time, Group: group, Count: len(ids), EventIDs: ids, Tags: r.Tags, Status: "open",
		}
		e.alerts = append(e.alerts, a)
		e.save(a)
		fired = append(fired, a)
	}
	cb := e.OnAlert
	e.mu.Unlock()
	if cb != nil {
		for _, a := range fired {
			cb(a)
		}
	}
	return fired
}

// advanceSequence feeds ev to a correlation rule (e.mu held) and returns an alert when the
// last step completes.
func (e *Engine) advanceSequence(r *Rule, ev *store.Event) *Alert {
	group := ""
	if r.GroupBy != "" {
		if group = ev.Get(r.GroupBy); group == "" {
			return nil // cannot correlate events that lack the key
		}
	}
	key := r.ID + "|" + group
	win := time.Duration(r.WindowSec) * time.Second
	if win <= 0 {
		win = 5 * time.Minute
	}
	st := e.seqs[key]
	if st == nil {
		st = &seqState{}
	}
	if (st.stage > 0 || st.have > 0) && ev.Time.Sub(st.start) > win {
		*st = seqState{} // the chain went stale
	}
	if !r.qs[st.stage].Match(ev) {
		if st.stage == 0 && st.have == 0 {
			delete(e.seqs, key)
		} else {
			e.seqs[key] = st
		}
		return nil
	}
	e.seqs[key] = st
	if st.stage == 0 && st.have == 0 {
		st.start = ev.Time
	}
	st.have++
	st.ids = append(st.ids, ev.ID)
	need := r.Steps[st.stage].Min
	if need < 1 {
		need = 1
	}
	if st.have < need {
		return nil
	}
	st.stage++
	st.have = 0
	if st.stage < len(r.qs) {
		return nil
	}
	ids := st.ids
	delete(e.seqs, key)
	if until, ok := e.cool[key]; ok && ev.Time.Before(until) {
		return nil
	}
	e.cool[key] = ev.Time.Add(win)
	e.seq++
	a := &Alert{
		ID: fmt.Sprintf("A-%05d", e.seq), RuleID: r.ID, Name: r.Name, Severity: r.Severity,
		Time: ev.Time, Group: group, Count: len(ids), EventIDs: ids, Tags: r.Tags, Status: "open",
	}
	e.alerts = append(e.alerts, a)
	e.save(a)
	return a
}

func (e *Engine) Alerts() []*Alert {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]*Alert, len(e.alerts))
	for i, a := range e.alerts {
		out[len(e.alerts)-1-i] = a
	}
	return out
}

// SetStatus updates an alert's status; returns false if the ID is unknown.
func (e *Engine) SetStatus(id, status string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, a := range e.alerts {
		if a.ID == id {
			a.Status = status
			e.save(a)
			return true
		}
	}
	return false
}

// AlertStore persists alerts (the platform database in production).
type AlertStore interface {
	Save(*Alert) error
	Load() ([]*Alert, error)
}

// UseStore loads previously saved alerts and saves every new alert and status change.
// Save errors are reported through OnSaveError; detection itself is never blocked.
func (e *Engine) UseStore(st AlertStore) error {
	prev, err := st.Load()
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.alerts = append(e.alerts, prev...)
	for _, a := range prev {
		var n int
		if _, err := fmt.Sscanf(a.ID, "A-%d", &n); err == nil && n > e.seq {
			e.seq = n
		}
	}
	e.store = st
	return nil
}

func (e *Engine) save(a *Alert) {
	if e.store == nil {
		return
	}
	if err := e.store.Save(a); err != nil && e.OnSaveError != nil {
		e.OnSaveError(err)
	}
}

// SetRule adds or replaces a rule by ID and recompiles; Delete removes one.
func (e *Engine) SetRule(r *Rule) error {
	cur := e.Rules()
	out := make([]*Rule, 0, len(cur)+1)
	replaced := false
	for _, x := range cur {
		if x.ID == r.ID {
			out = append(out, r)
			replaced = true
		} else {
			out = append(out, x)
		}
	}
	if !replaced {
		out = append(out, r)
	}
	return e.SetRules(out)
}

func (e *Engine) DeleteRule(id string) bool {
	cur := e.Rules()
	out := make([]*Rule, 0, len(cur))
	for _, x := range cur {
		if x.ID != id {
			out = append(out, x)
		}
	}
	if len(out) == len(cur) {
		return false
	}
	return e.SetRules(out) == nil
}

// AlertCount returns the number of alerts raised so far.
func (e *Engine) AlertCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.alerts)
}
