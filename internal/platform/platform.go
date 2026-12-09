// Package platform is Tracewire's "user & platform" ClickHouse database: alerts, rules,
// user profiles, API keys, the audit log and the file-ingest journal. Identity itself
// (passwords, sessions, MFA) lives in Keycloak; this database stores only what Tracewire
// needs to know about those users.
//
// Mutable entities use ReplacingMergeTree(version): every change is a new row and reads
// use FINAL, so the latest version wins without ClickHouse UPDATEs.
package platform

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/3tternp/tracewire/internal/chdb"
	"github.com/3tternp/tracewire/internal/rules"
	"github.com/3tternp/tracewire/internal/watcher"
)

const chTime = "2006-01-02 15:04:05.000"

var ddl = []string{
	`CREATE TABLE IF NOT EXISTS alerts (
  id String, rule_id String, name String, severity LowCardinality(String),
  time DateTime64(3,'UTC'), grp String, count UInt32, event_ids Array(UInt64),
  tags Array(String), status LowCardinality(String), version UInt64
) ENGINE = ReplacingMergeTree(version) ORDER BY id`,
	`CREATE TABLE IF NOT EXISTS rules (
  id String, name String, severity LowCardinality(String), query String,
  threshold UInt32, window_sec UInt32, group_by String, tags Array(String),
  disabled UInt8, deleted UInt8, updated_by String, version UInt64
) ENGINE = ReplacingMergeTree(version) ORDER BY id`,
	`ALTER TABLE rules ADD COLUMN IF NOT EXISTS steps String DEFAULT ''`,
	`CREATE TABLE IF NOT EXISTS users (
  sub String, username String, email String, name String, roles Array(String),
  first_seen DateTime64(3,'UTC'), last_seen DateTime64(3,'UTC'), version UInt64
) ENGINE = ReplacingMergeTree(version) ORDER BY sub`,
	`CREATE TABLE IF NOT EXISTS api_keys (
  id String, name String, hash String, role LowCardinality(String), prefix String,
  created_by String, created_at DateTime64(3,'UTC'), revoked UInt8, version UInt64
) ENGINE = ReplacingMergeTree(version) ORDER BY id`,
	`CREATE TABLE IF NOT EXISTS entities (
  kind LowCardinality(String), id String, owner String, name String, body String,
  deleted UInt8, updated_at DateTime64(3,'UTC'), version UInt64
) ENGINE = ReplacingMergeTree(version) ORDER BY (kind, id)`,
	`CREATE TABLE IF NOT EXISTS audit_log (
  time DateTime64(3,'UTC'), actor String, action LowCardinality(String), target String,
  detail String, ip String
) ENGINE = MergeTree PARTITION BY toYYYYMM(time) ORDER BY (time, actor)
TTL toDateTime(time) + INTERVAL 730 DAY`,
	`CREATE TABLE IF NOT EXISTS ingest_journal (
  time DateTime64(3,'UTC'), target String, file String, size UInt64, mtime DateTime64(3,'UTC'),
  sha256 String, events UInt64, formats Array(String), deleted UInt8, note String
) ENGINE = MergeTree PARTITION BY toYYYYMM(time) ORDER BY (time, file)`,
}

// Platform is the handle to the platform database.
type Platform struct {
	c       *chdb.Client
	alerts  *chdb.Inserter
	audit   *chdb.Inserter
	journal *chdb.Inserter
	ver     func() uint64

	keyMu    sync.RWMutex
	keys     map[string]APIKey // sha256(secret) -> key
	keysLoad time.Time
}

// Open creates the database and tables, and returns a ready Platform.
func Open(ctx context.Context, c *chdb.Client, onErr func(error)) (*Platform, error) {
	if err := c.CreateDatabase(ctx); err != nil {
		return nil, err
	}
	for _, q := range ddl {
		if err := c.Exec(ctx, q, nil); err != nil {
			return nil, fmt.Errorf("platform schema: %w", err)
		}
	}
	p := &Platform{c: c, keys: map[string]APIKey{}}
	var mu sync.Mutex
	var last uint64
	p.ver = func() uint64 { // strictly increasing version, safe for same-millisecond updates
		mu.Lock()
		defer mu.Unlock()
		v := uint64(time.Now().UnixMicro())
		if v <= last {
			v = last + 1
		}
		last = v
		return v
	}
	for _, x := range []struct {
		in    **chdb.Inserter
		table string
	}{{&p.alerts, "alerts"}, {&p.audit, "audit_log"}, {&p.journal, "ingest_journal"}} {
		*x.in = chdb.NewInserter(c, x.table, 1000, time.Second)
		(*x.in).OnError = onErr
	}
	return p, nil
}

func (p *Platform) Close() error {
	var first error
	for _, in := range []*chdb.Inserter{p.alerts, p.audit, p.journal} {
		if err := in.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// Flush forces queued writes to ClickHouse.
func (p *Platform) Flush() error {
	for _, in := range []*chdb.Inserter{p.alerts, p.audit, p.journal} {
		if err := in.Flush(); err != nil {
			return err
		}
	}
	return nil
}

func ts(t time.Time) string { return t.UTC().Format(chTime) }

func parseTS(s string) time.Time {
	t, _ := time.ParseInLocation(chTime, s, time.UTC)
	return t
}

func nz(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// ---- alerts (implements rules.AlertStore) ----

type alertRow struct {
	ID       string   `json:"id"`
	RuleID   string   `json:"rule_id"`
	Name     string   `json:"name"`
	Severity string   `json:"severity"`
	Time     string   `json:"time"`
	Grp      string   `json:"grp"`
	Count    uint32   `json:"count"`
	EventIDs []uint64 `json:"event_ids"`
	Tags     []string `json:"tags"`
	Status   string   `json:"status"`
	Version  uint64   `json:"version"`
}

func (p *Platform) Save(a *rules.Alert) error {
	ids := a.EventIDs
	if ids == nil {
		ids = []uint64{}
	}
	return p.alerts.Add(alertRow{a.ID, a.RuleID, a.Name, a.Severity, ts(a.Time), a.Group, uint32(a.Count), ids, nz(a.Tags), a.Status, p.ver()})
}

func (p *Platform) Load() ([]*rules.Alert, error) {
	var out []*rules.Alert
	err := p.c.Query(context.Background(), "SELECT id,rule_id,name,severity,time,grp,count,event_ids,tags,status,version FROM alerts FINAL ORDER BY time, id", nil, func(raw json.RawMessage) error {
		var r alertRow
		if err := json.Unmarshal(raw, &r); err != nil {
			return err
		}
		out = append(out, &rules.Alert{ID: r.ID, RuleID: r.RuleID, Name: r.Name, Severity: r.Severity, Time: parseTS(r.Time), Group: r.Grp, Count: int(r.Count), EventIDs: r.EventIDs, Tags: r.Tags, Status: r.Status})
		return nil
	})
	return out, err
}

// ---- rules ----

type ruleRow struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Severity  string   `json:"severity"`
	Query     string   `json:"query"`
	Threshold uint32   `json:"threshold"`
	WindowSec uint32   `json:"window_sec"`
	GroupBy   string   `json:"group_by"`
	Tags      []string `json:"tags"`
	Disabled  uint8    `json:"disabled"`
	Deleted   uint8    `json:"deleted"`
	UpdatedBy string   `json:"updated_by"`
	Version   uint64   `json:"version"`
	Steps     string   `json:"steps"` // JSON array, empty for plain rules
}

func stepsJSON(r *rules.Rule) string {
	if len(r.Steps) == 0 {
		return ""
	}
	b, _ := json.Marshal(r.Steps)
	return string(b)
}

func b2u(b bool) uint8 {
	if b {
		return 1
	}
	return 0
}

// SaveRule inserts a new version of the rule (synchronously, so it is visible to the next read).
func (p *Platform) SaveRule(r *rules.Rule, actor string) error {
	return p.c.Insert(context.Background(), "rules", []any{ruleRow{r.ID, r.Name, r.Severity, r.Query, uint32(r.Threshold), uint32(r.WindowSec), r.GroupBy, nz(r.Tags), b2u(r.Disabled), 0, actor, p.ver(), stepsJSON(r)}})
}

func (p *Platform) DeleteRule(id, actor string) error {
	return p.c.Insert(context.Background(), "rules", []any{ruleRow{ID: id, Tags: []string{}, Deleted: 1, UpdatedBy: actor, Version: p.ver()}})
}

func (p *Platform) ListRules() ([]*rules.Rule, error) {
	var out []*rules.Rule
	err := p.c.Query(context.Background(), "SELECT id,name,severity,query,threshold,window_sec,group_by,tags,disabled,deleted,updated_by,version,steps FROM rules FINAL WHERE deleted = 0 ORDER BY id", nil, func(raw json.RawMessage) error {
		var r ruleRow
		if err := json.Unmarshal(raw, &r); err != nil {
			return err
		}
		rule := &rules.Rule{ID: r.ID, Name: r.Name, Severity: r.Severity, Query: r.Query, Threshold: int(r.Threshold), WindowSec: int(r.WindowSec), GroupBy: r.GroupBy, Tags: r.Tags, Disabled: r.Disabled == 1}
		if r.Steps != "" {
			if err := json.Unmarshal([]byte(r.Steps), &rule.Steps); err != nil {
				return fmt.Errorf("rule %s: bad steps: %w", r.ID, err)
			}
		}
		out = append(out, rule)
		return nil
	})
	return out, err
}

// HasRules reports whether any rule (even deleted) was ever stored, so seeding runs once.
func (p *Platform) HasRules() (bool, error) {
	n := 0
	err := p.c.Query(context.Background(), "SELECT count() AS n FROM rules", nil, func(raw json.RawMessage) error {
		var r struct {
			N int `json:"n"`
		}
		json.Unmarshal(raw, &r)
		n = r.N
		return nil
	})
	return n > 0, err
}

// ---- users ----

// User is a Keycloak identity as seen by Tracewire.
type User struct {
	Sub       string    `json:"sub"`
	Username  string    `json:"username"`
	Email     string    `json:"email"`
	Name      string    `json:"name"`
	Roles     []string  `json:"roles"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

type userRow struct {
	Sub       string   `json:"sub"`
	Username  string   `json:"username"`
	Email     string   `json:"email"`
	Name      string   `json:"name"`
	Roles     []string `json:"roles"`
	FirstSeen string   `json:"first_seen"`
	LastSeen  string   `json:"last_seen"`
	Version   uint64   `json:"version"`
}

// TouchUser records a login/activity for a Keycloak user, preserving first_seen.
func (p *Platform) TouchUser(u User) error {
	ctx := context.Background()
	first := time.Now()
	_ = p.c.Query(ctx, "SELECT first_seen FROM users FINAL WHERE sub = {s:String}", map[string]string{"s": u.Sub}, func(raw json.RawMessage) error {
		var r struct {
			F string `json:"first_seen"`
		}
		if json.Unmarshal(raw, &r) == nil {
			first = parseTS(r.F)
		}
		return nil
	})
	return p.c.Insert(ctx, "users", []any{userRow{u.Sub, u.Username, u.Email, u.Name, nz(u.Roles), ts(first), ts(time.Now()), p.ver()}})
}

func (p *Platform) ListUsers() ([]User, error) {
	out := []User{}
	err := p.c.Query(context.Background(), "SELECT sub,username,email,name,roles,first_seen,last_seen,version FROM users FINAL ORDER BY last_seen DESC", nil, func(raw json.RawMessage) error {
		var r userRow
		if err := json.Unmarshal(raw, &r); err != nil {
			return err
		}
		out = append(out, User{r.Sub, r.Username, r.Email, r.Name, r.Roles, parseTS(r.FirstSeen), parseTS(r.LastSeen)})
		return nil
	})
	return out, err
}

// ---- API keys ----

// APIKey is a machine credential. Only a SHA-256 of the secret is stored.
type APIKey struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Role      string    `json:"role"` // ingest | viewer | analyst | admin
	Prefix    string    `json:"prefix"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	Revoked   bool      `json:"revoked"`
	hash      string
}

type keyRow struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Hash      string `json:"hash"`
	Role      string `json:"role"`
	Prefix    string `json:"prefix"`
	CreatedBy string `json:"created_by"`
	CreatedAt string `json:"created_at"`
	Revoked   uint8  `json:"revoked"`
	Version   uint64 `json:"version"`
}

var validKeyRoles = map[string]bool{"ingest": true, "viewer": true, "analyst": true, "admin": true}

func hashKey(secret string) string {
	s := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(s[:])
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// CreateKey makes a new key and returns its secret exactly once.
func (p *Platform) CreateKey(name, role, by string) (APIKey, string, error) {
	if !validKeyRoles[role] {
		return APIKey{}, "", fmt.Errorf("role must be one of ingest, viewer, analyst, admin")
	}
	secret := "twk_" + randHex(24)
	k := APIKey{ID: randHex(6), Name: name, Role: role, Prefix: secret[:8], CreatedBy: by, CreatedAt: time.Now().UTC(), hash: hashKey(secret)}
	if err := p.c.Insert(context.Background(), "api_keys", []any{keyRow{k.ID, k.Name, k.hash, k.Role, k.Prefix, by, ts(k.CreatedAt), 0, p.ver()}}); err != nil {
		return APIKey{}, "", err
	}
	p.refreshKeys()
	return k, secret, nil
}

func (p *Platform) RevokeKey(id, by string) error {
	keys, err := p.loadKeys()
	if err != nil {
		return err
	}
	for _, k := range keys {
		if k.ID == id {
			err := p.c.Insert(context.Background(), "api_keys", []any{keyRow{k.ID, k.Name, k.hash, k.Role, k.Prefix, k.CreatedBy, ts(k.CreatedAt), 1, p.ver()}})
			p.refreshKeys()
			return err
		}
	}
	return fmt.Errorf("no such key")
}

func (p *Platform) loadKeys() ([]APIKey, error) {
	var out []APIKey
	err := p.c.Query(context.Background(), "SELECT id,name,hash,role,prefix,created_by,created_at,revoked,version FROM api_keys FINAL ORDER BY created_at", nil, func(raw json.RawMessage) error {
		var r keyRow
		if err := json.Unmarshal(raw, &r); err != nil {
			return err
		}
		out = append(out, APIKey{ID: r.ID, Name: r.Name, Role: r.Role, Prefix: r.Prefix, CreatedBy: r.CreatedBy, CreatedAt: parseTS(r.CreatedAt), Revoked: r.Revoked == 1, hash: r.Hash})
		return nil
	})
	return out, err
}

// ListKeys returns all keys (never their secrets).
func (p *Platform) ListKeys() ([]APIKey, error) { return p.loadKeys() }

func (p *Platform) refreshKeys() {
	keys, err := p.loadKeys()
	if err != nil {
		return
	}
	m := make(map[string]APIKey, len(keys))
	for _, k := range keys {
		if !k.Revoked {
			m[k.hash] = k
		}
	}
	p.keyMu.Lock()
	p.keys, p.keysLoad = m, time.Now()
	p.keyMu.Unlock()
}

// VerifyKey checks a presented secret against the cached key set (refreshed every 30s,
// and immediately on create/revoke), so bad keys never cost a database query.
func (p *Platform) VerifyKey(secret string) (APIKey, bool) {
	p.keyMu.RLock()
	stale := time.Since(p.keysLoad) > 30*time.Second
	p.keyMu.RUnlock()
	if stale {
		p.refreshKeys()
	}
	p.keyMu.RLock()
	defer p.keyMu.RUnlock()
	k, ok := p.keys[hashKey(secret)]
	return k, ok
}

// ---- audit log ----

type auditRow struct {
	Time   string `json:"time"`
	Actor  string `json:"actor"`
	Action string `json:"action"`
	Target string `json:"target"`
	Detail string `json:"detail"`
	IP     string `json:"ip"`
}

// Audit records who did what. It never blocks or fails the request that caused it.
func (p *Platform) Audit(actor, action, target, detail, ip string) {
	if len(detail) > 2000 {
		detail = detail[:2000]
	}
	p.audit.Add(auditRow{ts(time.Now()), actor, action, target, detail, ip})
}

// AuditEntry is one audit record as returned to clients.
type AuditEntry struct {
	Time   time.Time `json:"time"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Target string    `json:"target"`
	Detail string    `json:"detail"`
	IP     string    `json:"ip"`
}

func (p *Platform) ListAudit(limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	p.audit.Flush()
	out := []AuditEntry{}
	err := p.c.Query(context.Background(), fmt.Sprintf("SELECT time,actor,action,target,detail,ip FROM audit_log ORDER BY time DESC LIMIT %d", limit), nil, func(raw json.RawMessage) error {
		var r auditRow
		if err := json.Unmarshal(raw, &r); err != nil {
			return err
		}
		out = append(out, AuditEntry{parseTS(r.Time), r.Actor, r.Action, r.Target, r.Detail, r.IP})
		return nil
	})
	return out, err
}

// ---- file-ingest journal (implements watcher.Journal) ----

type journalRow struct {
	Time    string   `json:"time"`
	Target  string   `json:"target"`
	File    string   `json:"file"`
	Size    uint64   `json:"size"`
	MTime   string   `json:"mtime"`
	SHA256  string   `json:"sha256"`
	Events  uint64   `json:"events"`
	Formats []string `json:"formats"`
	Deleted uint8    `json:"deleted"`
	Note    string   `json:"note"`
}

// Journal returns the watcher's journal backed by the platform database. Appends are
// synchronous: a file is never deleted before its journal row is stored.
func (p *Platform) Journal() watcher.Journal { return journalStore{p} }

type journalStore struct{ p *Platform }

func (j journalStore) Append(e watcher.JournalEntry) error {
	return j.p.c.Insert(context.Background(), "ingest_journal", []any{journalRow{ts(e.Time), e.Target, e.File, uint64(e.Size), ts(e.MTime), e.SHA256, uint64(e.Events), nz(e.Formats), b2u(e.Deleted), e.Note}})
}

func (j journalStore) Load() ([]watcher.JournalEntry, error) {
	var out []watcher.JournalEntry
	err := j.p.c.Query(context.Background(), "SELECT time,target,file,size,mtime,sha256,events,formats,deleted,note FROM ingest_journal ORDER BY time", nil, func(raw json.RawMessage) error {
		var r journalRow
		if err := json.Unmarshal(raw, &r); err != nil {
			return err
		}
		out = append(out, watcher.JournalEntry{Time: parseTS(r.Time), Target: r.Target, File: r.File, Size: int64(r.Size), MTime: parseTS(r.MTime), SHA256: r.SHA256, Events: int(r.Events), Formats: r.Formats, Deleted: r.Deleted == 1, Note: r.Note})
		return nil
	})
	return out, err
}

// ListJournal returns recent journal entries for the UI.
func (p *Platform) ListJournal(limit int) ([]watcher.JournalEntry, error) {
	all, err := journalStore{p}.Load()
	if len(all) > limit {
		all = all[len(all)-limit:]
	}
	for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
		all[i], all[j] = all[j], all[i]
	}
	return all, err
}

var _ = strings.TrimSpace

// ---- generic documents: saved queries, dashboards, teams, team membership ----

// Doc is a small mutable entity. Body is opaque JSON owned by the API layer.
type Doc struct {
	Kind      string          `json:"kind"`
	ID        string          `json:"id"`
	Owner     string          `json:"owner"`
	Name      string          `json:"name"`
	Body      json.RawMessage `json:"body"`
	UpdatedAt time.Time       `json:"updated_at"`
}

type docRow struct {
	Kind      string `json:"kind"`
	ID        string `json:"id"`
	Owner     string `json:"owner"`
	Name      string `json:"name"`
	Body      string `json:"body"`
	Deleted   uint8  `json:"deleted"`
	UpdatedAt string `json:"updated_at"`
	Version   uint64 `json:"version"`
}

// PutDoc stores a new version of the document (synchronously).
func (p *Platform) PutDoc(d Doc) error {
	if d.Kind == "" || d.ID == "" {
		return fmt.Errorf("document needs kind and id")
	}
	body := string(d.Body)
	if body == "" {
		body = "{}"
	}
	return p.c.Insert(context.Background(), "entities", []any{docRow{d.Kind, d.ID, d.Owner, d.Name, body, 0, ts(time.Now()), p.ver()}})
}

func (p *Platform) DeleteDoc(kind, id string) error {
	return p.c.Insert(context.Background(), "entities", []any{docRow{Kind: kind, ID: id, Body: "{}", Deleted: 1, UpdatedAt: ts(time.Now()), Version: p.ver()}})
}

// ListDocs returns the live documents of a kind, oldest first.
func (p *Platform) ListDocs(kind string) ([]Doc, error) {
	out := []Doc{}
	err := p.c.Query(context.Background(), "SELECT kind,id,owner,name,body,deleted,updated_at,version FROM entities FINAL WHERE kind = {k:String} AND deleted = 0 ORDER BY name, id",
		map[string]string{"k": kind}, func(raw json.RawMessage) error {
			var r docRow
			if err := json.Unmarshal(raw, &r); err != nil {
				return err
			}
			out = append(out, Doc{r.Kind, r.ID, r.Owner, r.Name, json.RawMessage(r.Body), parseTS(r.UpdatedAt)})
			return nil
		})
	return out, err
}

// GetDoc returns one live document, or ok=false.
func (p *Platform) GetDoc(kind, id string) (Doc, bool, error) {
	var d Doc
	found := false
	err := p.c.Query(context.Background(), "SELECT kind,id,owner,name,body,deleted,updated_at,version FROM entities FINAL WHERE kind = {k:String} AND id = {i:String} AND deleted = 0",
		map[string]string{"k": kind, "i": id}, func(raw json.RawMessage) error {
			var r docRow
			if err := json.Unmarshal(raw, &r); err != nil {
				return err
			}
			d, found = Doc{r.Kind, r.ID, r.Owner, r.Name, json.RawMessage(r.Body), parseTS(r.UpdatedAt)}, true
			return nil
		})
	return d, found, err
}
