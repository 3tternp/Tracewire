package kql

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/3tternp/tracewire/internal/chdb"
	"github.com/3tternp/tracewire/internal/store"
)

// TRACEWIRE_TEST_CH=http://127.0.0.1:8123 go test ./internal/kql
func TestKQLMatchesClickHouse(t *testing.T) {
	url := os.Getenv("TRACEWIRE_TEST_CH")
	if url == "" {
		t.Skip("set TRACEWIRE_TEST_CH to run")
	}
	db := fmt.Sprintf("tw_kql_%d", time.Now().UnixNano())
	c := chdb.New(chdb.Config{URL: url}, db)
	t.Cleanup(func() { c.WithDB("").Exec(context.Background(), "DROP DATABASE IF EXISTS "+db, nil) })
	ch, err := store.OpenClickHouse(context.Background(), c, 3650, func(err error) { t.Log(err) })
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	mem := seed(t)
	events, _ := mem.Search(context.Background(), store.Filter{Limit: 100})
	batch := make([]store.Event, len(events))
	for i, e := range events {
		batch[i] = *e
	}
	if _, err := ch.AppendBatch(batch); err != nil {
		t.Fatal(err)
	}
	ch.Sync()
	for _, q := range []string{
		`events`, `events | where host == "web-1"`, `events | where event_id == "4625" | where time > ago(1h)`,
		`events | where level in ("error","crit") and msg contains "failed"`, `events | where not (host == "web-1")`,
		`events | where msg has_any ("powershell","nothing")`, `events | where status > 400 and status < 500`,
		`events | where msg has "fail"`, `events | where msg has "Failed"`, `events | where msg has "enc"`, `events | where msg !has "failed"`,
		`events | order by status desc | take 2`, `events | order by status asc`, `events | order by host desc, time asc`,
		`events | summarize count() by host | top 2 by count_`, `events | summarize count() by host | order by host desc | take 2`,
		`events | where msg matches regex "^GET /\\w+ \\d+$"`, `events | where host startswith "web" and msg endswith "bob"`,
		`events | where host =~ "WEB-2"`, `events | where host in~ ("WEB-2","DB-1")`,
		`events | where time > datetime("2026-03-01T11:00:00Z")`, `events | where host !in ("web-1")`,
		`events | where msg !contains "login"`, `events | where host == "x'; DROP TABLE events; --"`,
		`events | order by host asc | take 3`, `events | project host, msg`,
		`events | summarize count() by host | order by count_ desc`, `events | summarize dcount(src_ip) by host`,
		`events | where time > ago(1h) | summarize count() by bin(time, 10m)`, `events | summarize count() by source, level`,
		`events | summarize sum(status) by host`, `events | summarize avg(status)`, `events | count`, `events | distinct host`,
	} {
		pl, err := Parse(q, now)
		if err != nil {
			t.Fatalf("%q: %v", q, err)
		}
		a, err := pl.Run(context.Background(), ch)
		if err != nil {
			t.Errorf("%q on clickhouse: %v", q, err)
			continue
		}
		b, _ := pl.Run(context.Background(), mem)
		for _, r := range append(a.Rows, b.Rows...) {
			delete(r, "id") // assigned per store on append
		}
		if fmt.Sprint(a.Rows, a.Columns) != fmt.Sprint(b.Rows, b.Columns) {
			t.Errorf("%q differs\n ch : %v\n mem: %v", q, a.Rows, b.Rows)
		}
	}
}
