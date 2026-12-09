package kql

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/3tternp/tracewire/internal/store"
)

var now = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func seed(t testing.TB) store.Store {
	m := store.NewMemory()
	base := now.Add(-30 * time.Minute)
	_, err := m.AppendBatch([]store.Event{
		{Time: base, Source: "syslog", Host: "web-1", Level: "error", Msg: "Failed login for root from 1.2.3.4", Fields: map[string]string{"src_ip": "1.2.3.4", "event_id": "4625", "status": "401"}},
		{Time: base.Add(time.Minute), Source: "syslog", Host: "web-1", Level: "error", Msg: "Failed login for admin from 1.2.3.4", Fields: map[string]string{"src_ip": "1.2.3.4", "event_id": "4625", "status": "401"}},
		{Time: base.Add(2 * time.Minute), Source: "syslog", Host: "web-2", Level: "info", Msg: "Accepted publickey for bob", Fields: map[string]string{"src_ip": "5.6.7.8", "event_id": "4624"}},
		{Time: base.Add(3 * time.Minute), Source: "access", Host: "web-1", Level: "warning", Msg: "GET /admin 404", Fields: map[string]string{"src_ip": "1.2.3.4", "status": "404"}},
		{Time: now.Add(-5 * time.Hour), Source: "access", Host: "db-1", Level: "crit", Msg: "old and PowerShell -enc", Fields: map[string]string{"status": "500"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func run(t *testing.T, st store.Store, q string) *Result {
	t.Helper()
	pl, err := Parse(q, now)
	if err != nil {
		t.Fatalf("parse %q: %v", q, err)
	}
	r, err := pl.Run(context.Background(), st)
	if err != nil {
		t.Fatalf("run %q: %v", q, err)
	}
	return r
}

func TestPipelines(t *testing.T) {
	st := seed(t)
	cases := []struct {
		q    string
		rows int
		chk  func(*Result) string
	}{
		{`events`, 5, nil},
		{`events | where host == "web-1"`, 3, nil},
		{`SecurityEvent | where event_id == "4625" | where time > ago(1h)`, 2, nil},
		{`events | where level in ("error","crit") and msg contains "failed"`, 2, nil},
		{`events | where not (host == "web-1")`, 2, nil},
		{`events | where msg has_any ("powershell","nothing")`, 1, nil},
		{`events | where msg has "fail"`, 0, nil},
		{`events | where msg has "Failed"`, 2, nil},
		{`events | where msg has "enc"`, 1, nil},
		{`events | where msg !has "failed"`, 3, nil},
		{`events | where status > 400 and status < 500`, 3, nil},
		{`events | order by status desc | take 2`, 2, nil},
		{`events | order by host desc, time asc | take 5`, 5, nil},
		{`events | where msg matches regex "^GET /\\w+ \\d+$"`, 1, nil},
		{`events | where host startswith "web" and msg endswith "bob"`, 1, nil},
		{`events | where host =~ "WEB-2"`, 1, nil},
		{`events | where time > datetime("2026-03-01T11:00:00Z")`, 4, nil},
		{`events | take 2`, 2, nil},
		{`events | order by host asc | take 1`, 1, func(r *Result) string {
			if r.Rows[0]["host"] != "db-1" {
				return "want db-1 first"
			}
			return ""
		}},
		{`events | project host, msg | take 1`, 1, func(r *Result) string {
			if len(r.Columns) != 2 || r.Columns[0] != "host" {
				return "columns " + strings.Join(r.Columns, ",")
			}
			return ""
		}},
		{`events | summarize count() by host | order by count_ desc`, 3, func(r *Result) string {
			if r.Rows[0]["host"] != "web-1" || r.Rows[0]["count_"] != "3" {
				return "web-1 should lead with 3"
			}
			return ""
		}},
		{`events | summarize n = dcount(src_ip) by host`, 3, nil},
		{`events | where time > ago(1h) | summarize count() by bin(time, 10m)`, 1, nil},
		{`events | summarize count()`, 1, func(r *Result) string {
			if r.Rows[0]["count_"] != "5" {
				return "count 5"
			}
			return ""
		}},
		{`events | count`, 1, nil},
		{`events | distinct host`, 3, nil},
		{`events | top 2 by host asc`, 2, nil},
		{`events | summarize max(status) by host | top 1 by max_status`, 1, func(r *Result) string {
			if r.Rows[0]["host"] != "db-1" {
				return "db-1 has status 500"
			}
			return ""
		}},
		{`| where host == "db-1"`, 1, nil},
		{`where host == "db-1"`, 1, nil},
	}
	for _, c := range cases {
		r := run(t, st, c.q)
		if len(r.Rows) != c.rows {
			t.Errorf("%q: %d rows, want %d", c.q, len(r.Rows), c.rows)
			continue
		}
		if c.chk != nil {
			if msg := c.chk(r); msg != "" {
				t.Errorf("%q: %s (%v)", c.q, msg, r.Rows)
			}
		}
	}
}

func TestParseErrors(t *testing.T) {
	for _, q := range []string{
		``, `events |`, `events | frobnicate`, `events | where`, `events | where host ==`, `events | where host == "x`,
		`events | where host in "a"`, `events | where status > abc`, `events | where msg matches regex "("`,
		`events | summarize count() by bin(host, 5m)`, `events | summarize median(x)`, `events | take -1`,
		`events | summarize count() | where host == "x"`, `events | where time contains "x"`, `a b c`,
		`events | where host == "x" extra`, `events | where time > ago(5y)`,
	} {
		if _, err := Parse(q, now); err == nil {
			t.Errorf("expected an error for %q", q)
		}
	}
}

// order by / top are evaluated by the store, so they are exact even when
// far more than MaxScan events match.
func TestOrderBeyondScanCap(t *testing.T) {
	m := store.NewMemory()
	var evs []store.Event
	for i := 0; i < MaxScan+2500; i++ {
		evs = append(evs, store.Event{Time: now.Add(-time.Duration(i) * time.Second), Source: "s", Host: "h", Msg: "m",
			Fields: map[string]string{"n": fmt.Sprint(i)}})
	}
	if _, err := m.AppendBatch(evs); err != nil {
		t.Fatal(err)
	}
	r := run(t, m, `events | order by n desc | take 1`)
	if len(r.Rows) != 1 || r.Rows[0]["n"] != fmt.Sprint(MaxScan+2499) {
		t.Fatalf("want n=%d, got %v", MaxScan+2499, r.Rows)
	}
	r = run(t, m, `events | order by time asc | take 1`)
	if r.Rows[0]["n"] != fmt.Sprint(MaxScan+2499) {
		t.Fatalf("oldest event missing: %v", r.Rows)
	}
}
