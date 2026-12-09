package store_test

import (
	"context"
	"fmt"
	"os"
	"sort"
	"testing"
	"time"

	"github.com/3tternp/tracewire/internal/chdb"
	"github.com/3tternp/tracewire/internal/query"
	"github.com/3tternp/tracewire/internal/store"
)

// Run with: TRACEWIRE_TEST_CH=http://127.0.0.1:8123 go test ./internal/store
func chClient(t *testing.T) *chdb.Client {
	url := os.Getenv("TRACEWIRE_TEST_CH")
	if url == "" {
		t.Skip("set TRACEWIRE_TEST_CH to a ClickHouse HTTP URL to run")
	}
	db := fmt.Sprintf("tw_test_%d", time.Now().UnixNano())
	c := chdb.New(chdb.Config{URL: url, User: os.Getenv("TRACEWIRE_TEST_CH_USER"), Password: os.Getenv("TRACEWIRE_TEST_CH_PASSWORD")}, db)
	t.Cleanup(func() { c.WithDB("").Exec(context.Background(), "DROP DATABASE IF EXISTS "+db, nil) })
	return c
}

func corpus() []store.Event {
	base := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	return []store.Event{
		{Time: base, Source: "syslog", Host: "web-1", Level: "error", Msg: "Failed login for root from 1.2.3.4", Fields: map[string]string{"src_ip": "1.2.3.4", "user": "root"}},
		{Time: base.Add(time.Second), Source: "syslog", Host: "web-2", Level: "info", Msg: "Accepted publickey for bob", Fields: map[string]string{"src_ip": "5.6.7.8", "user": "bob"}},
		{Time: base.Add(2 * time.Second), Source: "access", Host: "web-1", Level: "warning", Msg: "GET /admin 404", Fields: map[string]string{"src_ip": "1.2.3.4", "status": "404"}},
		{Time: base.Add(3 * time.Second), Source: "cef", Host: "fw", Level: "high", Msg: "Port scan détecté", Fields: map[string]string{"ti.hit": "true", "ti.sources": "feodo,tor"}},
		{Time: base.Add(4 * time.Second), Source: "text", Msg: "o'brien said \"hi\" \\ and `ticks`; DROP TABLE events; --"},
	}
}

func TestClickHouseStoreMatchesMemorySemantics(t *testing.T) {
	ctx := context.Background()
	c := chClient(t)
	ch, err := store.OpenClickHouse(ctx, c, 30, func(err error) { t.Log("flush error:", err) })
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	mem := store.NewMemory()
	for _, st := range []store.Store{ch, mem} {
		if _, err := st.AppendBatch(corpus()); err != nil {
			t.Fatal(err)
		}
		if err := st.Sync(); err != nil {
			t.Fatal(err)
		}
	}
	if n, _ := ch.Count(ctx); n != 5 {
		t.Fatalf("count=%d", n)
	}
	queries := []string{
		"", "host=web-1", "host!=web-1", `msg~"failed LOGIN"`, "msg!~login", "failed",
		"src_ip=1.2.3.4", "src_ip!=1.2.3.4", "user=bob OR user=root", "host=web-1 AND level=warning",
		"ti.hit=true", "ti.sources~tor", `msg~"détecté"`, `msg~"O'BRIEN"`, `msg~"DROP TABLE"`,
		`msg~"\"hi\""`, "msg~`ticks`", "level!=info AND source=syslog", "nokey=x", "nokey!=x",
		`host="web-1'; DROP TABLE events; --"`, `msg~"1' OR '1'='1"`,
	}
	for _, qs := range queries {
		q, err := query.Parse(qs)
		if err != nil {
			t.Fatalf("%q: %v", qs, err)
		}
		a, err := ch.Search(ctx, store.Filter{Query: q, Limit: 100})
		if err != nil {
			t.Fatalf("%q: clickhouse: %v", qs, err)
		}
		b, _ := mem.Search(ctx, store.Filter{Query: q, Limit: 100})
		key := func(es []*store.Event) []string {
			var o []string
			for _, e := range es {
				o = append(o, e.Msg)
			}
			sort.Strings(o)
			return o
		}
		ka, kb := key(a), key(b)
		if fmt.Sprint(ka) != fmt.Sprint(kb) {
			t.Errorf("%q:\n clickhouse=%v\n memory    =%v", qs, ka, kb)
		}
	}
	if n, _ := ch.Count(ctx); n != 5 { // injection attempts must not have dropped anything
		t.Fatalf("table damaged: %d rows", n)
	}

	all, _ := ch.Search(ctx, store.Filter{Limit: 10})
	if len(all) != 5 || all[0].Msg[:2] != "o'" || all[4].Host != "web-1" {
		t.Errorf("newest-first order wrong: %v", all[0].Msg)
	}
	if all[1].Fields["ti.sources"] != "feodo,tor" || all[1].Time.Format(time.RFC3339) != "2026-03-01T10:00:03Z" {
		t.Errorf("round trip: %+v", all[1])
	}
	recent, _ := ch.Search(ctx, store.Filter{Since: time.Date(2026, 3, 1, 10, 0, 3, 0, time.UTC)})
	if len(recent) != 2 {
		t.Errorf("since: %d", len(recent))
	}
	e, _ := ch.Append(store.Event{Msg: "single"})
	ch.Sync()
	if got, _ := ch.Search(ctx, store.Filter{Limit: 1}); got[0].ID != e.ID {
		t.Errorf("append/search id: %d vs %d", got[0].ID, e.ID)
	}
}

func TestAnalyticsMatchMemory(t *testing.T) {
	ctx := context.Background()
	ch, err := store.OpenClickHouse(ctx, chClient(t), 30, func(err error) { t.Log("flush error:", err) })
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	mem := store.NewMemory()
	for _, st := range []store.Store{ch, mem} {
		if _, err := st.AppendBatch(corpus()); err != nil {
			t.Fatal(err)
		}
		st.Sync()
	}
	filters := []store.Filter{{}, {Query: mustQ(t, "src_ip=1.2.3.4")}, {Query: mustQ(t, "host!=web-1")}}
	specs := []store.AggSpec{
		{}, {By: []string{"host"}}, {By: []string{"host", "level"}}, {By: []string{"src_ip"}},
		{BinSec: 2}, {BinSec: 60, By: []string{"source"}},
		{Fn: "dcount", Field: "src_ip"}, {Fn: "dcount", Field: "host", By: []string{"source"}},
		{Fn: "sum", Field: "status", By: []string{"host"}}, {Fn: "max", Field: "status"},
		{By: []string{"host"}, Limit: 1},
	}
	for fi, f := range filters {
		for si, sp := range specs {
			a, err := ch.Aggregate(ctx, f, sp)
			if err != nil {
				t.Fatalf("filter %d spec %d: %v", fi, si, err)
			}
			b, _ := mem.Aggregate(ctx, f, sp)
			if fmt.Sprint(a) != fmt.Sprint(b) {
				t.Errorf("filter %d spec %d (%+v)\n ch : %v\n mem: %v", fi, si, sp, a, b)
			}
		}
		x, err := ch.FieldNames(ctx, f, 50)
		if err != nil {
			t.Fatal(err)
		}
		y, _ := mem.FieldNames(ctx, f, 50)
		if fmt.Sprint(x) != fmt.Sprint(y) {
			t.Errorf("filter %d field names\n ch : %v\n mem: %v", fi, x, y)
		}
	}
}

func mustQ(t *testing.T, s string) store.Query {
	q, err := query.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return q
}
