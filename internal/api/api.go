// Package api exposes Tracewire over HTTP and serves the embedded UI.
package api

import (
	"crypto/subtle"
	"encoding/json"
	"io/fs"
	"net/http"
	"strconv"
	"time"

	"github.com/3tternp/tracewire/internal/ingest"
	"github.com/3tternp/tracewire/internal/query"
	"github.com/3tternp/tracewire/internal/rules"
	"github.com/3tternp/tracewire/internal/store"
)

type Server struct {
	Store  *store.Store
	Engine *rules.Engine
	Key    string // API key required for writes and reads; empty disables auth
	UI     fs.FS
}

// Process stores one event and runs detection.
func (s *Server) Process(e store.Event) (*store.Event, []*rules.Alert, error) {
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
	if s.UI != nil {
		mux.Handle("/", http.FileServerFS(s.UI))
	}
	return mux
}
