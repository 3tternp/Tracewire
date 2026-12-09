// Package api exposes Tracewire over HTTP and serves the embedded UI.
package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/3tternp/tracewire/internal/auth"
	"github.com/3tternp/tracewire/internal/importer"
	"github.com/3tternp/tracewire/internal/intel"

	"github.com/3tternp/tracewire/internal/ingest"
	"github.com/3tternp/tracewire/internal/logparse"
	"github.com/3tternp/tracewire/internal/platform"
	"github.com/3tternp/tracewire/internal/query"
	"github.com/3tternp/tracewire/internal/rules"
	"github.com/3tternp/tracewire/internal/store"
	"github.com/3tternp/tracewire/internal/watcher"
)

type Server struct {
	Store  store.Store
	Engine *rules.Engine
	UI     fs.FS

	// Authentication. OIDC (Keycloak) authenticates people; API keys authenticate
	// machines. BootstrapKey is an env-supplied admin key used to create the first
	// DB-managed keys. With none of these configured the API is open (dev mode).
	OIDC         *auth.OIDC
	BootstrapKey string
	Platform     *platform.Platform // alerts/rules/users/keys/audit (ClickHouse); nil = not persisted
	Docs         DocStore           // saved queries, dashboards, teams; defaults to Platform
	UIClientID   string             // public Keycloak client the browser UI logs in with
	OpenDev      bool               // explicit dev mode: no credentials required (only honoured when neither OIDC nor a bootstrap key is set)

	// Threat intel (optional). Catalog drives /api/intel/*, Index powers enrichment,
	// Syncer downloads feeds. All nil-safe.
	Catalog *intel.Catalog
	Index   *intel.Index
	Syncer  *intel.Syncer
	HTTP    *http.Client // used for API lookups (tests inject a stub)

	liveOnce   sync.Once
	memParsers struct { // parsers when there is no platform database
		sync.Mutex
		m map[string]logparse.Parser
	}
	Live *ingest.Pipeline // live ingest (syslog UDP/TCP, raw HTTP) and the parser registry

	Watchers []*watcher.Watcher // SMB / folder watchers, shown in /api/watch

	syncMu     sync.Mutex
	syncing    bool
	lastSync   []intel.SyncResult
	lastSyncAt time.Time
}

func (s *Server) enricher() *intel.Enricher {
	if s.Index == nil {
		return nil
	}
	return &intel.Enricher{Index: s.Index}
}

// Process stores one event and runs detection.
func (s *Server) Process(e store.Event) (*store.Event, []*rules.Alert, error) {
	s.enricher().Enrich(&e)
	saved, err := s.Store.Append(e)
	if err != nil {
		return nil, nil, err
	}
	return saved, s.Engine.Evaluate(saved), nil
}

// ---- authentication & authorisation ----

// Principal is the authenticated caller.
type Principal struct {
	Name string `json:"name"`
	Role string `json:"role"` // viewer | analyst | admin | ingest
	Kind string `json:"kind"` // oidc | key | bootstrap-key | open
	Sub  string `json:"sub,omitempty"`
}

const (
	permRead   = "read"
	permWrite  = "write"
	permIngest = "ingest"
	permAdmin  = "admin"
)

var rolePerms = map[string]map[string]bool{
	"viewer":  {permRead: true},
	"analyst": {permRead: true, permWrite: true, permIngest: true},
	"admin":   {permRead: true, permWrite: true, permIngest: true, permAdmin: true},
	"ingest":  {permIngest: true},
}

type ctxKey struct{}

func principalOf(r *http.Request) Principal {
	p, _ := r.Context().Value(ctxKey{}).(Principal)
	return p
}

var errNoCreds = errors.New("authentication required")

func (s *Server) authConfigured() bool {
	if s.OIDC != nil || s.BootstrapKey != "" {
		return true
	}
	return s.Platform != nil && !s.OpenDev
}

func (s *Server) authenticate(r *http.Request) (Principal, int, error) {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		if s.OIDC == nil {
			return Principal{}, 401, errors.New("bearer tokens are not accepted: Keycloak is not configured")
		}
		c, err := s.OIDC.Verify(r.Context(), strings.TrimPrefix(h, "Bearer "))
		if err != nil {
			return Principal{}, 401, err
		}
		if c.Role == "" {
			return Principal{}, 403, errors.New("your account has no Tracewire role (ask an admin for tracewire-viewer, -analyst or -admin in Keycloak)")
		}
		name := c.Username
		if name == "" {
			name = c.Subject
		}
		s.touchUser(c, r)
		return Principal{Name: name, Role: c.Role, Kind: "oidc", Sub: c.Subject}, 0, nil
	}
	if k := r.Header.Get("X-API-Key"); k != "" {
		if s.BootstrapKey != "" && subtle.ConstantTimeCompare([]byte(k), []byte(s.BootstrapKey)) == 1 {
			return Principal{Name: "bootstrap-key", Role: "admin", Kind: "bootstrap-key"}, 0, nil
		}
		if s.Platform != nil {
			if key, ok := s.Platform.VerifyKey(k); ok {
				return Principal{Name: "key:" + key.Name, Role: key.Role, Kind: "key"}, 0, nil
			}
		}
		return Principal{}, 401, errors.New("invalid API key")
	}
	if !s.authConfigured() {
		return Principal{Name: "anonymous", Role: "admin", Kind: "open"}, 0, nil
	}
	return Principal{}, 401, errNoCreds
}

var (
	touchMu   sync.Mutex
	touchSeen = map[string]time.Time{}
)

// touchUser records Keycloak users in the platform DB (at most every 10 minutes each).
func (s *Server) touchUser(c *auth.Claims, r *http.Request) {
	if s.Platform == nil {
		return
	}
	touchMu.Lock()
	last, seen := touchSeen[c.Subject]
	if seen && time.Since(last) < 10*time.Minute {
		touchMu.Unlock()
		return
	}
	touchSeen[c.Subject] = time.Now()
	touchMu.Unlock()
	go func() {
		s.Platform.TouchUser(platform.User{Sub: c.Subject, Username: c.Username, Email: c.Email, Name: c.Name, Roles: c.Roles})
		if !seen {
			s.Platform.Audit(c.Username, "login", "", "role="+c.Role, r.RemoteAddr)
		}
	}()
}

// need wraps a handler with authentication and a permission check ("" = any signed-in caller).
func (s *Server) need(perm string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, code, err := s.authenticate(r)
		if err != nil {
			if code == 401 {
				w.Header().Set("WWW-Authenticate", `Bearer realm="tracewire"`)
			}
			writeJSON(w, code, map[string]string{"error": err.Error()})
			return
		}
		if perm != "" && !rolePerms[p.Role][perm] {
			writeJSON(w, 403, map[string]string{"error": "role " + p.Role + " may not do this (needs " + perm + ")"})
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, p)))
	}
}

func (s *Server) audit(r *http.Request, action, target, detail string) {
	if s.Platform != nil {
		s.Platform.Audit(principalOf(r).Name, action, target, detail, r.RemoteAddr)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		n, err := s.Store.Count(r.Context())
		if err != nil {
			writeJSON(w, 503, map[string]any{"status": "degraded", "error": "log store unreachable"})
			return
		}
		writeJSON(w, 200, map[string]any{"status": "ok", "events": n})
	})
	mux.HandleFunc("GET /api/config", func(w http.ResponseWriter, r *http.Request) { // public: lets the UI pick its login flow
		cfg := map[string]any{"auth": "open"}
		switch {
		case s.OIDC != nil:
			cfg = map[string]any{"auth": "oidc", "issuer": s.OIDC.Issuer(), "client_id": s.UIClientID}
		case s.authConfigured():
			cfg = map[string]any{"auth": "key"}
		}
		writeJSON(w, 200, cfg)
	})
	mux.HandleFunc("GET /api/me", s.need("", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, principalOf(r))
	}))
	mux.HandleFunc("POST /api/ingest", s.need(permIngest, func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 32<<20)
		evs, err := ingest.ParseJSON(r.Body)
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		alerts := 0
		for _, e := range evs {
			_, a, err := s.Process(e)
			if err != nil {
				writeJSON(w, 500, map[string]string{"error": err.Error()})
				return
			}
			alerts += len(a)
		}
		writeJSON(w, 202, map[string]int{"accepted": len(evs), "alerts": alerts})
	}))
	mux.HandleFunc("GET /api/search", s.need(permRead, func(w http.ResponseWriter, r *http.Request) {
		q, err := query.Parse(r.URL.Query().Get("q"))
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		limit := 100
		if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
		var since time.Time
		if m, err := strconv.Atoi(r.URL.Query().Get("since_min")); err == nil && m > 0 {
			since = time.Now().Add(-time.Duration(m) * time.Minute)
		}
		out, err := s.Store.Search(r.Context(), store.Filter{Query: q, Since: since, Limit: limit})
		if err != nil {
			writeJSON(w, 500, map[string]string{"error": "search failed: " + err.Error()})
			return
		}
		if out == nil {
			out = []*store.Event{}
		}
		writeJSON(w, 200, map[string]any{"count": len(out), "events": out})
	}))
	mux.HandleFunc("GET /api/alerts", s.need(permRead, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, s.Engine.Alerts())
	}))
	mux.HandleFunc("POST /api/alerts/{id}/status", s.need(permWrite, func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Status string }
		if json.NewDecoder(r.Body).Decode(&body) != nil || (body.Status != "open" && body.Status != "ack" && body.Status != "closed") {
			writeJSON(w, 400, map[string]string{"error": "status must be open|ack|closed"})
			return
		}
		if !s.Engine.SetStatus(r.PathValue("id"), body.Status) {
			writeJSON(w, 404, map[string]string{"error": "not found"})
			return
		}
		s.audit(r, "alert.status", r.PathValue("id"), body.Status)
		writeJSON(w, 200, map[string]string{"status": body.Status})
	}))
	mux.HandleFunc("GET /api/rules", s.need(permRead, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, s.Engine.Rules())
	}))
	mux.HandleFunc("PUT /api/rules/{id}", s.need(permAdmin, func(w http.ResponseWriter, r *http.Request) {
		var rule rules.Rule
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&rule); err != nil {
			writeJSON(w, 400, map[string]string{"error": "bad rule JSON: " + err.Error()})
			return
		}
		rule.ID = r.PathValue("id")
		if err := s.Engine.SetRule(&rule); err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		if s.Platform != nil {
			if err := s.Platform.SaveRule(&rule, principalOf(r).Name); err != nil {
				writeJSON(w, 500, map[string]string{"error": "rule active but not persisted: " + err.Error()})
				return
			}
		}
		s.audit(r, "rule.save", rule.ID, rule.Name)
		writeJSON(w, 200, rule)
	}))
	mux.HandleFunc("DELETE /api/rules/{id}", s.need(permAdmin, func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !s.Engine.DeleteRule(id) {
			writeJSON(w, 404, map[string]string{"error": "not found"})
			return
		}
		if s.Platform != nil {
			if err := s.Platform.DeleteRule(id, principalOf(r).Name); err != nil {
				writeJSON(w, 500, map[string]string{"error": "rule removed but not persisted: " + err.Error()})
				return
			}
		}
		s.audit(r, "rule.delete", id, "")
		writeJSON(w, 200, map[string]string{"deleted": id})
	}))
	needPlatform := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if s.Platform == nil {
				writeJSON(w, 501, map[string]string{"error": "platform database not configured"})
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("GET /api/users", s.need(permAdmin, needPlatform(func(w http.ResponseWriter, r *http.Request) {
		u, err := s.Platform.ListUsers()
		if err != nil {
			writeJSON(w, 500, map[string]string{"error": err.Error()})
			return
		}
		team := map[string]string{}
		if ms, err := s.Platform.ListDocs("membership"); err == nil {
			for _, m := range ms {
				var b struct {
					TeamID string `json:"team_id"`
				}
				if json.Unmarshal(m.Body, &b) == nil {
					team[m.ID] = b.TeamID
				}
			}
		}
		out := make([]map[string]any, 0, len(u))
		for _, x := range u {
			out = append(out, map[string]any{"sub": x.Sub, "username": x.Username, "email": x.Email, "name": x.Name, "roles": x.Roles,
				"first_seen": x.FirstSeen, "last_seen": x.LastSeen, "team_id": team[x.Sub]})
		}
		writeJSON(w, 200, out)
	})))
	mux.HandleFunc("GET /api/keys", s.need(permAdmin, needPlatform(func(w http.ResponseWriter, r *http.Request) {
		k, err := s.Platform.ListKeys()
		if err != nil {
			writeJSON(w, 500, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, k)
	})))
	mux.HandleFunc("POST /api/keys", s.need(permAdmin, needPlatform(func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Name, Role string }
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body) != nil || strings.TrimSpace(body.Name) == "" {
			writeJSON(w, 400, map[string]string{"error": "name and role required"})
			return
		}
		if _, ok := rolePerms[body.Role]; !ok {
			writeJSON(w, 400, map[string]string{"error": "role must be ingest|viewer|analyst|admin"})
			return
		}
		k, secret, err := s.Platform.CreateKey(body.Name, body.Role, principalOf(r).Name)
		if err != nil {
			writeJSON(w, 500, map[string]string{"error": err.Error()})
			return
		}
		s.audit(r, "key.create", k.ID, body.Name+" role="+body.Role)
		writeJSON(w, 201, map[string]any{"key": k, "secret": secret, "note": "shown once; store it now"})
	})))
	mux.HandleFunc("DELETE /api/keys/{id}", s.need(permAdmin, needPlatform(func(w http.ResponseWriter, r *http.Request) {
		if err := s.Platform.RevokeKey(r.PathValue("id"), principalOf(r).Name); err != nil {
			writeJSON(w, 500, map[string]string{"error": err.Error()})
			return
		}
		s.audit(r, "key.revoke", r.PathValue("id"), "")
		writeJSON(w, 200, map[string]string{"revoked": r.PathValue("id")})
	})))
	mux.HandleFunc("GET /api/audit", s.need(permAdmin, needPlatform(func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if n <= 0 || n > 1000 {
			n = 200
		}
		a, err := s.Platform.ListAudit(n)
		if err != nil {
			writeJSON(w, 500, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, a)
	})))
	mux.HandleFunc("GET /api/journal", s.need(permRead, needPlatform(func(w http.ResponseWriter, r *http.Request) {
		j, err := s.Platform.ListJournal(200)
		if err != nil {
			writeJSON(w, 500, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, j)
	})))
	s.registerFeatures(mux)
	s.registerChain(mux)
	s.registerParsers(mux)
	mux.HandleFunc("POST /api/import", s.need(permIngest, s.handleImport))
	mux.HandleFunc("POST /api/analyze", s.need(permIngest, s.handleAnalyze))
	mux.HandleFunc("GET /api/import/formats", s.need(permRead, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, importer.Formats)
	}))
	mux.HandleFunc("GET /api/watch", s.need(permRead, func(w http.ResponseWriter, r *http.Request) {
		out := []watcher.Status{}
		for _, x := range s.Watchers {
			out = append(out, x.Status())
		}
		writeJSON(w, 200, out)
	}))
	mux.HandleFunc("GET /api/intel/sources", s.need(permRead, s.handleSources))
	mux.HandleFunc("GET /api/intel/lookup", s.need(permRead, s.handleLookup))
	mux.HandleFunc("POST /api/intel/lookup/run", s.need(permWrite, s.handleLookupRun))
	mux.HandleFunc("POST /api/intel/sync", s.need(permAdmin, s.handleSync))
	mux.HandleFunc("GET /api/intel/sync", s.need(permRead, s.handleSyncStatus))
	if s.UI != nil {
		mux.Handle("/", http.FileServerFS(s.UI))
	}
	return mux
}

// ---- offline import ----

const maxImportBytes = 512 << 20

func (s *Server) handleImport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	opts := importer.Options{Format: q.Get("format"), Source: q.Get("source"), Host: q.Get("host")}
	if y, err := strconv.Atoi(q.Get("year")); err == nil {
		opts.Year = y
	}
	detect := q.Get("detect") != "false"
	r.Body = http.MaxBytesReader(w, r.Body, maxImportBytes)

	var results []importer.Result
	var batch []store.Event
	var ferr error
	flush := func() {
		if len(batch) == 0 || ferr != nil {
			batch = batch[:0]
			return
		}
		ferr = s.ProcessBatch(batch, detect)
		batch = batch[:0]
	}
	emit := func(e store.Event) {
		batch = append(batch, e)
		if len(batch) >= 5000 {
			flush()
		}
	}
	run := func(name string, rd io.Reader) {
		results = append(results, importer.File(name, rd, opts, emit)...)
		flush()
	}

	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		mr, err := r.MultipartReader()
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		for {
			part, err := mr.NextPart()
			if err != nil {
				break
			}
			if part.FileName() == "" {
				continue
			}
			run(part.FileName(), part)
		}
	} else {
		name := q.Get("filename")
		if name == "" {
			name = "upload"
		}
		run(name, r.Body)
	}
	if ferr != nil {
		writeJSON(w, 500, map[string]string{"error": "store error: " + ferr.Error()})
		return
	}
	total, alerts := 0, 0
	for _, x := range results {
		total += x.Events
	}
	alerts = s.Engine.AlertCount()
	s.audit(r, "import", opts.Source, strconv.Itoa(len(results))+" file(s), "+strconv.Itoa(total)+" events")
	writeJSON(w, 200, map[string]any{"files": results, "events": total, "alerts_total": alerts})
}

// ProcessBatch stores events in time order, enriching each, and (optionally) runs detection.
func (s *Server) ProcessBatch(batch []store.Event, detect bool) error {
	_, err := s.processBatch(batch, detect)
	return err
}

func (s *Server) processBatch(batch []store.Event, detect bool) ([]*store.Event, error) {
	en := s.enricher()
	for i := range batch {
		en.Enrich(&batch[i])
	}
	saved, err := s.Store.AppendBatch(batch)
	if err != nil {
		return nil, err
	}
	if detect {
		for _, e := range saved {
			s.Engine.Evaluate(e)
		}
	}
	return saved, nil
}

// ---- threat intel ----

func (s *Server) handleSources(w http.ResponseWriter, r *http.Request) {
	if s.Catalog == nil {
		writeJSON(w, 200, map[string]any{"summary": nil, "sources": []any{}})
		return
	}
	q := r.URL.Query()
	list := s.Catalog.Filter(q.Get("kind"), q.Get("ioc"), q.Get("q"))
	counts := map[string]int{}
	if s.Index != nil {
		counts = s.Index.Counts()
	}
	type row struct {
		intel.Source
		Loaded int  `json:"loaded"`
		Ready  bool `json:"ready"`
	}
	rows := make([]row, len(list))
	for i, x := range list {
		rows[i] = row{x, counts[x.ID], x.KeyAvailable()}
	}
	writeJSON(w, 200, map[string]any{"summary": s.Catalog.Summary(), "count": len(rows), "sources": rows})
}

func (s *Server) handleLookup(w http.ResponseWriter, r *http.Request) {
	ioc := strings.TrimSpace(r.URL.Query().Get("ioc"))
	if ioc == "" || s.Catalog == nil {
		writeJSON(w, 400, map[string]string{"error": "ioc query parameter required"})
		return
	}
	l := intel.Resolve(s.Catalog, s.Index, ioc)
	if l.Type == "" {
		writeJSON(w, 400, map[string]string{"error": "not a recognised indicator (ip, domain, url, hash, email, cve)"})
		return
	}
	writeJSON(w, 200, l)
}

func (s *Server) handleLookupRun(w http.ResponseWriter, r *http.Request) {
	ioc := strings.TrimSpace(r.URL.Query().Get("ioc"))
	if ioc == "" || s.Catalog == nil || intel.TypeOf(ioc) == "" {
		writeJSON(w, 400, map[string]string{"error": "valid ioc query parameter required"})
		return
	}
	var ids []string
	if v := r.URL.Query().Get("ids"); v != "" {
		ids = strings.Split(v, ",")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	writeJSON(w, 200, intel.RunAPIs(ctx, s.Catalog, s.HTTP, ioc, ids))
}

func (s *Server) handleSync(w http.ResponseWriter, r *http.Request) {
	if s.Catalog == nil || s.Syncer == nil {
		writeJSON(w, 503, map[string]string{"error": "intel not configured"})
		return
	}
	var body struct {
		IDs []string `json:"ids"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	s.audit(r, "intel.sync", "", strings.Join(body.IDs, ","))
	var srcs []intel.Source
	for _, x := range s.Catalog.Filter(intel.KindFeed, "", "") {
		if len(body.IDs) == 0 || contains(body.IDs, x.ID) {
			srcs = append(srcs, x)
		}
	}
	s.syncMu.Lock()
	if s.syncing {
		s.syncMu.Unlock()
		writeJSON(w, 409, map[string]string{"error": "sync already running"})
		return
	}
	s.syncing = true
	s.syncMu.Unlock()
	go func() {
		res := s.Syncer.Sync(context.Background(), srcs)
		s.syncMu.Lock()
		s.syncing, s.lastSync, s.lastSyncAt = false, res, time.Now()
		s.syncMu.Unlock()
	}()
	writeJSON(w, 202, map[string]any{"started": len(srcs)})
}

func (s *Server) handleSyncStatus(w http.ResponseWriter, r *http.Request) {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	ok := 0
	for _, x := range s.lastSync {
		if x.OK {
			ok++
		}
	}
	size := 0
	if s.Index != nil {
		size = s.Index.Size()
	}
	writeJSON(w, 200, map[string]any{"running": s.syncing, "finished_at": s.lastSyncAt, "ok": ok, "failed": len(s.lastSync) - ok, "indicators": size, "results": s.lastSync})
}

func contains(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

// IngestFile parses one file (unwrapping archives), enriches and stores its events,
// runs detection, and returns only after everything is handed to the store.
// It is the ingestion path shared by the SMB / folder watchers.
func (s *Server) IngestFile(name string, r io.Reader, o importer.Options, detect bool) ([]importer.Result, error) {
	var batch []store.Event
	var ferr error
	flush := func() {
		if len(batch) > 0 && ferr == nil {
			ferr = s.ProcessBatch(batch, detect)
		}
		batch = batch[:0]
	}
	res := importer.File(name, r, o, func(e store.Event) {
		batch = append(batch, e)
		if len(batch) >= 5000 {
			flush()
		}
	})
	flush()
	return res, ferr
}
