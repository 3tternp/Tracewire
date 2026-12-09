package platform

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/3tternp/tracewire/internal/chdb"
	"github.com/3tternp/tracewire/internal/rules"
	"github.com/3tternp/tracewire/internal/store"
	"github.com/3tternp/tracewire/internal/watcher"
)

func open(t *testing.T) *Platform {
	url := os.Getenv("TRACEWIRE_TEST_CH")
	if url == "" {
		t.Skip("set TRACEWIRE_TEST_CH to a ClickHouse HTTP URL to run")
	}
	db := fmt.Sprintf("tw_plat_test_%d", time.Now().UnixNano())
	c := chdb.New(chdb.Config{URL: url}, db)
	t.Cleanup(func() { c.WithDB("").Exec(context.Background(), "DROP DATABASE IF EXISTS "+db, nil) })
	p, err := Open(context.Background(), c, func(err error) { t.Log("async error:", err) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

func TestAlertsLatestVersionWins(t *testing.T) {
	p := open(t)
	e := rules.New()
	if err := e.UseStore(p); err != nil {
		t.Fatal(err)
	}
	_ = e.SetRules([]*rules.Rule{{ID: "r", Name: "n", Query: "host=a", Tags: []string{"T1"}}})
	ev := fakeEv{}.ev()
	a := e.Evaluate(&ev)
	e.SetStatus(a[0].ID, "ack")
	e.SetStatus(a[0].ID, "closed")
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	got, err := p.Load()
	if err != nil || len(got) != 1 || got[0].Status != "closed" || got[0].Tags[0] != "T1" || len(got[0].EventIDs) != 1 {
		t.Fatalf("load: %+v %v", got, err)
	}
	e2 := rules.New() // restart
	e2.UseStore(p)
	_ = e2.SetRules([]*rules.Rule{{ID: "r", Query: "host=a"}})
	ev2 := fakeEv{}.ev()
	if n := e2.Evaluate(&ev2); n[0].ID != "A-00002" {
		t.Errorf("sequence after restart: %s", n[0].ID)
	}
}

func TestRulesCRUD(t *testing.T) {
	p := open(t)
	if has, _ := p.HasRules(); has {
		t.Fatal("fresh db has rules")
	}
	r := &rules.Rule{ID: "r1", Name: "one", Severity: "high", Query: "a=b", Threshold: 5, WindowSec: 60, GroupBy: "ip", Tags: []string{"x"}}
	if err := p.SaveRule(r, "alice"); err != nil {
		t.Fatal(err)
	}
	r.Name, r.Disabled = "renamed", true
	p.SaveRule(r, "bob")
	p.SaveRule(&rules.Rule{ID: "r2", Query: "c=d"}, "bob")
	got, _ := p.ListRules()
	if len(got) != 2 || got[0].Name != "renamed" || !got[0].Disabled || got[0].Threshold != 5 || got[0].GroupBy != "ip" {
		t.Fatalf("%+v", got)
	}
	p.DeleteRule("r2", "bob")
	got, _ = p.ListRules()
	if len(got) != 1 {
		t.Fatalf("delete: %d rules", len(got))
	}
	if has, _ := p.HasRules(); !has {
		t.Error("HasRules false")
	}
}

func TestUsersKeepFirstSeen(t *testing.T) {
	p := open(t)
	u := User{Sub: "kc-1", Username: "alice", Email: "a@x.io", Roles: []string{"tracewire-admin"}}
	p.TouchUser(u)
	time.Sleep(30 * time.Millisecond)
	u.Roles = []string{"tracewire-analyst"}
	p.TouchUser(u)
	list, _ := p.ListUsers()
	if len(list) != 1 || list[0].Roles[0] != "tracewire-analyst" || !list[0].LastSeen.After(list[0].FirstSeen) {
		t.Fatalf("%+v", list)
	}
}

func TestAPIKeyLifecycle(t *testing.T) {
	p := open(t)
	if _, _, err := p.CreateKey("x", "root", "alice"); err == nil {
		t.Error("bad role accepted")
	}
	k, secret, err := p.CreateKey("collector", "ingest", "alice")
	if err != nil || !strings.HasPrefix(secret, "twk_") || len(secret) < 40 {
		t.Fatalf("create: %v %q", err, secret)
	}
	got, ok := p.VerifyKey(secret)
	if !ok || got.Role != "ingest" || got.ID != k.ID {
		t.Fatalf("verify: %+v %v", got, ok)
	}
	if _, ok := p.VerifyKey(secret + "x"); ok {
		t.Error("wrong secret accepted")
	}
	list, _ := p.ListKeys()
	if len(list) != 1 || list[0].Prefix != secret[:8] {
		t.Errorf("list: %+v", list)
	}
	rows, _ := p.c.WithDB(p.c.DB), 0
	_ = rows
	var stored string
	p.c.Query(context.Background(), "SELECT hash FROM api_keys", nil, func(r json.RawMessage) error { stored = string(r); return nil })
	if strings.Contains(stored, secret) {
		t.Fatal("secret stored in clear")
	}
	if err := p.RevokeKey(k.ID, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, ok := p.VerifyKey(secret); ok {
		t.Error("revoked key still valid")
	}
	if err := p.RevokeKey("nope", "alice"); err == nil {
		t.Error("revoking unknown key succeeded")
	}
}

func TestAuditAndJournal(t *testing.T) {
	p := open(t)
	p.Audit("alice", "alert.status", "A-00001", "closed", "10.0.0.1")
	p.Audit("bob", "rule.delete", "r1", "", "")
	a, err := p.ListAudit(10)
	if err != nil || len(a) != 2 || a[0].Actor == "" {
		t.Fatalf("audit: %+v %v", a, err)
	}
	j := p.Journal()
	now := time.Now().UTC().Truncate(time.Millisecond)
	if err := j.Append(watcher.JournalEntry{Time: now, Target: "smb://h/s", File: "a.log", Size: 10, MTime: now, SHA256: "ab", Events: 3, Formats: []string{"syslog"}, Deleted: false, Note: "delete failed"}); err != nil {
		t.Fatal(err)
	}
	got, _ := j.Load()
	if len(got) != 1 || got[0].File != "a.log" || got[0].Events != 3 || got[0].Deleted || got[0].Formats[0] != "syslog" || !got[0].MTime.Equal(now) {
		t.Fatalf("journal: %+v", got)
	}
}

type fakeEv struct{}

func (fakeEv) ev() store.Event { return store.Event{ID: 1, Time: time.Now(), Host: "a"} }

func TestDocsAndCorrelationRulePersist(t *testing.T) {
	p := open(t)
	if err := p.PutDoc(Doc{Kind: "dashboard", ID: "d1", Owner: "ana", Name: "Overview", Body: json.RawMessage(`{"widgets":[1,2]}`)}); err != nil {
		t.Fatal(err)
	}
	if err := p.PutDoc(Doc{Kind: "dashboard", ID: "d1", Owner: "ana", Name: "Overview v2", Body: json.RawMessage(`{"widgets":[]}`)}); err != nil {
		t.Fatal(err)
	}
	p.PutDoc(Doc{Kind: "team", ID: "t1", Name: "SOC", Body: json.RawMessage(`{}`)})
	ds, err := p.ListDocs("dashboard")
	if err != nil || len(ds) != 1 || ds[0].Name != "Overview v2" || string(ds[0].Body) != `{"widgets":[]}` {
		t.Fatalf("docs: %+v %v", ds, err)
	}
	if ts, _ := p.ListDocs("team"); len(ts) != 1 {
		t.Fatalf("kinds leaked: %+v", ts)
	}
	if err := p.DeleteDoc("dashboard", "d1"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := p.GetDoc("dashboard", "d1"); ok {
		t.Fatal("deleted doc still visible")
	}
	// correlation rule steps survive the round trip
	r := &rules.Rule{ID: "seq", Name: "bf then ok", GroupBy: "src_ip", WindowSec: 120, Steps: []rules.Step{{Name: "f", Query: "msg~failed", Min: 3}, {Query: "msg~accepted"}}}
	if err := p.SaveRule(r, "test"); err != nil {
		t.Fatal(err)
	}
	got, err := p.ListRules()
	if err != nil || len(got) != 1 || len(got[0].Steps) != 2 || got[0].Steps[0].Min != 3 || got[0].Steps[1].Query != "msg~accepted" {
		t.Fatalf("rules: %+v %v", got, err)
	}
}
