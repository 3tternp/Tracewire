// Package api exposes Tracewire over HTTP and serves the embedded UI.
package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/3tternp/tracewire/internal/importer"
	"github.com/3tternp/tracewire/internal/intel"

	"github.com/3tternp/tracewire/internal/ingest"
	"github.com/3tternp/tracewire/internal/query"
	"github.com/3tternp/tracewire/internal/rules"
	"github.com/3tternp/tracewire/internal/store"
	"github.com/3tternp/tracewire/internal/watcher"
)

type Server struct {
	Store  *store.Store
	Engine *rules.Engine
	Key    string // API key required for writes and reads; empty disables auth
	UI     fs.FS

	// Threat intel (optional). Catalog drives /api/intel/*, Index powers enrichment,
	// Syncer downloads feeds. All nil-safe.
	Catalog *intel.Catalog
	Index   *intel.Index
	Syncer  *intel.Syncer
	HTTP    *http.Client // used for API lookups (tests inject a stub)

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

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.Key != "" {
			got := r.Header.Get("X-API-Key")
			if subtle.ConstantTimeCompare([]byte(got), []byte(s.Key)) != 1 {
				http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
				return
			}
		}
		next(w, r)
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
		writeJSON(w, 200, map[string]any{"status": "ok", "events": s.Store.Len()})
	})
	mux.HandleFunc("POST /api/ingest", s.auth(func(w http.ResponseWriter, r *http.Request) {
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
	mux.HandleFunc("GET /api/search", s.auth(func(w http.ResponseWriter, r *http.Request) {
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
		out := []*store.Event{}
		s.Store.Scan(func(e *store.Event) bool {
			if !since.IsZero() && e.Time.Before(since) {
				return true
			}
			if q.Match(e) {
				out = append(out, e)
			}
			return len(out) < limit
		})
		writeJSON(w, 200, map[string]any{"count": len(out), "events": out})
	}))
	mux.HandleFunc("GET /api/alerts", s.auth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, s.Engine.Alerts())
	}))
	mux.HandleFunc("POST /api/alerts/{id}/status", s.auth(func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Status string }
		if json.NewDecoder(r.Body).Decode(&body) != nil || (body.Status != "open" && body.Status != "ack" && body.Status != "closed") {
			writeJSON(w, 400, map[string]string{"error": "status must be open|ack|closed"})
			return
		}
		if !s.Engine.SetStatus(r.PathValue("id"), body.Status) {
			writeJSON(w, 404, map[string]string{"error": "not found"})
			return
		}
		writeJSON(w, 200, map[string]string{"status": body.Status})
	}))
	mux.HandleFunc("GET /api/rules", s.auth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, s.Engine.Rules())
	}))
	mux.HandleFunc("POST /api/import", s.auth(s.handleImport))
	mux.HandleFunc("GET /api/import/formats", s.auth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, importer.Formats)
	}))
	mux.HandleFunc("GET /api/watch", s.auth(func(w http.ResponseWriter, r *http.Request) {
		out := []watcher.Status{}
		for _, x := range s.Watchers {
			out = append(out, x.Status())
		}
		writeJSON(w, 200, out)
	}))
	mux.HandleFunc("GET /api/intel/sources", s.auth(s.handleSources))
	mux.HandleFunc("GET /api/intel/lookup", s.auth(s.handleLookup))
	mux.HandleFunc("POST /api/intel/lookup/run", s.auth(s.handleLookupRun))
	mux.HandleFunc("POST /api/intel/sync", s.auth(s.handleSync))
	mux.HandleFunc("GET /api/intel/sync", s.auth(s.handleSyncStatus))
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
	writeJSON(w, 200, map[string]any{"files": results, "events": total, "alerts_total": alerts})
}

// ProcessBatch stores events in time order, enriching each, and (optionally) runs detection.
func (s *Server) ProcessBatch(batch []store.Event, detect bool) error {
	en := s.enricher()
	for i := range batch {
		en.Enrich(&batch[i])
	}
	saved, err := s.Store.AppendBatch(batch)
	if err != nil {
		return err
	}
	if detect {
		for _, e := range saved {
			s.Engine.Evaluate(e)
		}
	}
	return nil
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
