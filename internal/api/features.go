package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/3tternp/tracewire/internal/kql"
	"github.com/3tternp/tracewire/internal/ocsf"
	"github.com/3tternp/tracewire/internal/platform"
	"github.com/3tternp/tracewire/internal/query"
	"github.com/3tternp/tracewire/internal/store"
)

// DocStore holds saved queries, dashboards and teams. *platform.Platform implements it.
type DocStore interface {
	PutDoc(platform.Doc) error
	DeleteDoc(kind, id string) error
	ListDocs(kind string) ([]platform.Doc, error)
	GetDoc(kind, id string) (platform.Doc, bool, error)
}

func (s *Server) docs() DocStore {
	if s.Docs != nil {
		return s.Docs
	}
	if s.Platform != nil {
		return s.Platform
	}
	return nil
}

func newID() string {
	b := make([]byte, 6)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func errJSON(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func (s *Server) needDocs(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.docs() == nil {
			errJSON(w, 501, "platform database not configured")
			return
		}
		h(w, r)
	}
}

// filterFrom builds a store.Filter from ?q= (hunt syntax) and ?since_min=.
func filterFrom(r *http.Request, defMin int) (store.Filter, error) {
	q, err := query.Parse(r.URL.Query().Get("q"))
	if err != nil {
		return store.Filter{}, err
	}
	f := store.Filter{Query: q}
	m := defMin
	if n, err := strconv.Atoi(r.URL.Query().Get("since_min")); err == nil && n >= 0 {
		m = n
	}
	if m > 0 {
		f.Since = time.Now().Add(-time.Duration(m) * time.Minute)
	}
	return f, nil
}

var niceBuckets = []int{10, 30, 60, 300, 600, 1800, 3600, 3 * 3600, 6 * 3600, 12 * 3600, 86400}

func pickBucket(rangeSec int) int {
	for _, b := range niceBuckets {
		if rangeSec/b <= 60 {
			return b
		}
	}
	return 86400
}

func (s *Server) registerFeatures(mux *http.ServeMux) {
	// ---- Event Explorer ----
	mux.HandleFunc("GET /api/explore/histogram", s.need(permRead, func(w http.ResponseWriter, r *http.Request) {
		f, err := filterFrom(r, 60)
		if err != nil {
			errJSON(w, 400, err.Error())
			return
		}
		to := time.Now().UTC()
		from := f.Since
		if from.IsZero() {
			from = to.Add(-24 * time.Hour)
			f.Since = from
		}
		sec := pickBucket(int(to.Sub(from).Seconds()))
		rows, err := store.Histogram(r.Context(), s.Store, f, sec)
		if err != nil {
			errJSON(w, 500, err.Error())
			return
		}
		have := map[int64]int64{}
		for _, b := range rows {
			have[b.T.Unix()] = b.N
		}
		out := []store.Bucket{}
		step := int64(sec)
		for t := from.Unix() / step * step; t <= to.Unix(); t += step {
			out = append(out, store.Bucket{T: time.Unix(t, 0).UTC(), N: have[t]})
		}
		writeJSON(w, 200, map[string]any{"bucket_sec": sec, "from": from, "to": to, "buckets": out})
	}))
	mux.HandleFunc("GET /api/explore/facets", s.need(permRead, func(w http.ResponseWriter, r *http.Request) {
		f, err := filterFrom(r, 60)
		if err != nil {
			errJSON(w, 400, err.Error())
			return
		}
		fields := []string{"host", "source", "level"}
		if v := r.URL.Query().Get("fields"); v != "" {
			fields = nil
			for _, x := range strings.Split(v, ",") {
				if x = strings.TrimSpace(x); x != "" {
					fields = append(fields, x)
				}
			}
		}
		if len(fields) > 12 {
			errJSON(w, 400, "at most 12 fields")
			return
		}
		n := 10
		if v, err := strconv.Atoi(r.URL.Query().Get("n")); err == nil && v > 0 && v <= 100 {
			n = v
		}
		out := map[string][]store.FieldCount{}
		for _, fld := range fields {
			fc, err := store.Facets(r.Context(), s.Store, f, fld, n)
			if err != nil {
				errJSON(w, 500, err.Error())
				return
			}
			out[fld] = fc
		}
		writeJSON(w, 200, out)
	}))
	mux.HandleFunc("GET /api/explore/fields", s.need(permRead, func(w http.ResponseWriter, r *http.Request) {
		f, err := filterFrom(r, 60)
		if err != nil {
			errJSON(w, 400, err.Error())
			return
		}
		fc, err := s.Store.FieldNames(r.Context(), f, 200)
		if err != nil {
			errJSON(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, fc)
	}))

	// ---- KQL ----
	mux.HandleFunc("POST /api/kql/run", s.need(permRead, func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Query string }
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body) != nil || strings.TrimSpace(body.Query) == "" {
			errJSON(w, 400, "query required")
			return
		}
		pl, err := kql.Parse(body.Query, time.Now())
		if err != nil {
			errJSON(w, 400, err.Error())
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		res, err := pl.Run(ctx, s.Store)
		if err != nil {
			errJSON(w, 500, "query failed: "+err.Error())
			return
		}
		writeJSON(w, 200, res)
	}))
	mux.HandleFunc("GET /api/kql/samples", s.need(permRead, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, kqlSamples)
	}))
	s.docRoutes(mux, "/api/kql/queries", "kql_query", func(d *docIn) string {
		if strings.TrimSpace(d.Query) == "" {
			return "query required"
		}
		if _, err := kql.Parse(d.Query, time.Now()); err != nil {
			return err.Error()
		}
		return ""
	})
	s.docRoutes(mux, "/api/dashboards", "dashboard", func(d *docIn) string {
		if len(d.Widgets) > 24 {
			return "at most 24 widgets"
		}
		for i, wd := range d.Widgets {
			if len(wd.Title) > 80 {
				return "widget titles are limited to 80 characters"
			}
			switch wd.Type {
			case "stat", "bar", "pie", "timeseries", "table":
			default:
				return "widget " + strconv.Itoa(i+1) + ": type must be stat, bar, pie, timeseries or table"
			}
			if _, err := kql.Parse(wd.Query, time.Now()); err != nil {
				return "widget " + strconv.Itoa(i+1) + ": " + err.Error()
			}
		}
		return ""
	})
	mux.HandleFunc("GET /api/dashboard-templates", s.need(permRead, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, dashboardTemplates)
	}))

	// ---- OCSF ----
	mux.HandleFunc("GET /api/ocsf/classes", s.need(permRead, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"version": ocsf.Version, "classes": ocsf.Classes()})
	}))
	mux.HandleFunc("POST /api/ocsf/parse", s.need(permRead, func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Text   string `json:"text"`
			Events []struct {
				Time   time.Time         `json:"time"`
				Source string            `json:"source"`
				Host   string            `json:"host"`
				Level  string            `json:"level"`
				Msg    string            `json:"msg"`
				Fields map[string]string `json:"fields"`
			} `json:"events"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&body) != nil {
			errJSON(w, 400, "bad JSON")
			return
		}
		now := time.Now().UTC()
		out := []map[string]any{}
		for _, e := range body.Events {
			if len(out) >= 500 {
				break
			}
			out = append(out, ocsf.FromEvent(&store.Event{Time: e.Time, Source: e.Source, Host: e.Host, Level: e.Level, Msg: e.Msg, Fields: e.Fields}))
		}
		if strings.TrimSpace(body.Text) != "" {
			text := strings.TrimSpace(body.Text)
			if strings.HasPrefix(text, "{") && json.Valid([]byte(text)) {
				out = append(out, ocsf.Parse(text, now)) // one JSON document, possibly multi-line
			} else {
				for _, ln := range strings.Split(text, "\n") {
					if ln = strings.TrimSpace(ln); ln != "" && len(out) < 500 {
						out = append(out, ocsf.Parse(ln, now))
					}
				}
			}
		}
		if len(out) == 0 {
			errJSON(w, 400, "provide text or events")
			return
		}
		writeJSON(w, 200, map[string]any{"count": len(out), "events": out})
	}))

	// ---- Teams ----
	mux.HandleFunc("GET /api/teams", s.need(permRead, s.needDocs(func(w http.ResponseWriter, r *http.Request) {
		teams, err := s.docs().ListDocs("team")
		if err != nil {
			errJSON(w, 500, err.Error())
			return
		}
		members, _ := s.docs().ListDocs("membership")
		count := map[string]int{}
		for _, m := range members {
			var b struct {
				TeamID string `json:"team_id"`
			}
			if json.Unmarshal(m.Body, &b) == nil && b.TeamID != "" {
				count[b.TeamID]++
			}
		}
		out := []map[string]any{}
		for _, t := range teams {
			var b struct {
				Description string `json:"description"`
			}
			json.Unmarshal(t.Body, &b)
			out = append(out, map[string]any{"id": t.ID, "name": t.Name, "description": b.Description, "members": count[t.ID], "created_at": t.UpdatedAt})
		}
		writeJSON(w, 200, out)
	})))
	mux.HandleFunc("POST /api/teams", s.need(permAdmin, s.needDocs(func(w http.ResponseWriter, r *http.Request) {
		var b struct{ Name, Description string }
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&b) != nil || strings.TrimSpace(b.Name) == "" || len(b.Name) > 80 || len(b.Description) > 500 {
			errJSON(w, 400, "name (max 80) required; description max 500")
			return
		}
		existing, _ := s.docs().ListDocs("team")
		for _, t := range existing {
			if strings.EqualFold(t.Name, strings.TrimSpace(b.Name)) {
				errJSON(w, 409, "a team with this name already exists")
				return
			}
		}
		body, _ := json.Marshal(map[string]string{"description": b.Description})
		d := platform.Doc{Kind: "team", ID: newID(), Owner: principalOf(r).Name, Name: strings.TrimSpace(b.Name), Body: body}
		if err := s.docs().PutDoc(d); err != nil {
			errJSON(w, 500, err.Error())
			return
		}
		s.audit(r, "team.create", d.ID, d.Name)
		writeJSON(w, 201, map[string]any{"id": d.ID, "name": d.Name, "description": b.Description, "members": 0})
	})))
	mux.HandleFunc("DELETE /api/teams/{id}", s.need(permAdmin, s.needDocs(func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if _, ok, _ := s.docs().GetDoc("team", id); !ok {
			errJSON(w, 404, "not found")
			return
		}
		if len(s.teamMembers(id)) > 0 {
			errJSON(w, 409, "team still has members; move them first")
			return
		}
		if err := s.docs().DeleteDoc("team", id); err != nil {
			errJSON(w, 500, err.Error())
			return
		}
		s.audit(r, "team.delete", id, "")
		writeJSON(w, 200, map[string]string{"deleted": id})
	})))
	mux.HandleFunc("GET /api/teams/{id}/members", s.need(permRead, s.needDocs(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, s.teamMembers(r.PathValue("id")))
	})))
	mux.HandleFunc("PUT /api/users/{sub}/team", s.need(permAdmin, s.needDocs(func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			TeamID string `json:"team_id"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&b) != nil {
			errJSON(w, 400, "bad JSON")
			return
		}
		if b.TeamID != "" {
			if _, ok, _ := s.docs().GetDoc("team", b.TeamID); !ok {
				errJSON(w, 404, "no such team")
				return
			}
		}
		sub := r.PathValue("sub")
		body, _ := json.Marshal(map[string]string{"team_id": b.TeamID})
		if err := s.docs().PutDoc(platform.Doc{Kind: "membership", ID: sub, Owner: principalOf(r).Name, Name: sub, Body: body}); err != nil {
			errJSON(w, 500, err.Error())
			return
		}
		s.audit(r, "user.team", sub, b.TeamID)
		writeJSON(w, 200, map[string]string{"sub": sub, "team_id": b.TeamID})
	})))
}

// teamMembers lists the user subs assigned to a team.
func (s *Server) teamMembers(teamID string) []string {
	out := []string{}
	ms, _ := s.docs().ListDocs("membership")
	for _, m := range ms {
		var b struct {
			TeamID string `json:"team_id"`
		}
		if json.Unmarshal(m.Body, &b) == nil && b.TeamID == teamID {
			out = append(out, m.ID)
		}
	}
	sort.Strings(out)
	return out
}

// ---- generic owner/shared documents (saved queries, dashboards) ----

type widget struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Type  string `json:"type"` // stat | bar | pie | timeseries | table
	Query string `json:"query"`
	W     int    `json:"w,omitempty"` // grid columns 1-12
	H     int    `json:"h,omitempty"`
}

type docIn struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Category    string   `json:"category,omitempty"`
	Query       string   `json:"query,omitempty"`
	Shared      bool     `json:"shared"`
	Widgets     []widget `json:"widgets,omitempty"`
}

type docOut struct {
	docIn
	ID        string    `json:"id"`
	Owner     string    `json:"owner"`
	UpdatedAt time.Time `json:"updated_at"`
	Mine      bool      `json:"mine"`
}

func (s *Server) docRoutes(mux *http.ServeMux, base, kind string, validate func(*docIn) string) {
	toOut := func(d platform.Doc, me Principal) (docOut, bool) {
		var in docIn
		json.Unmarshal(d.Body, &in)
		in.Name = d.Name
		mine := d.Owner == me.Name
		if !mine && !in.Shared && me.Role != "admin" {
			return docOut{}, false
		}
		return docOut{in, d.ID, d.Owner, d.UpdatedAt, mine}, true
	}
	mux.HandleFunc("GET "+base, s.need(permRead, s.needDocs(func(w http.ResponseWriter, r *http.Request) {
		ds, err := s.docs().ListDocs(kind)
		if err != nil {
			errJSON(w, 500, err.Error())
			return
		}
		me := principalOf(r)
		out := []docOut{}
		for _, d := range ds {
			if o, ok := toOut(d, me); ok {
				out = append(out, o)
			}
		}
		writeJSON(w, 200, out)
	})))
	mux.HandleFunc("GET "+base+"/{id}", s.need(permRead, s.needDocs(func(w http.ResponseWriter, r *http.Request) {
		d, ok, err := s.docs().GetDoc(kind, r.PathValue("id"))
		if err != nil {
			errJSON(w, 500, err.Error())
			return
		}
		if !ok {
			errJSON(w, 404, "not found")
			return
		}
		o, visible := toOut(d, principalOf(r))
		if !visible {
			errJSON(w, 404, "not found")
			return
		}
		writeJSON(w, 200, o)
	})))
	save := func(w http.ResponseWriter, r *http.Request, id string) {
		var in docIn
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in) != nil {
			errJSON(w, 400, "bad JSON")
			return
		}
		in.Name = strings.TrimSpace(in.Name)
		if in.Name == "" || len(in.Name) > 120 || len(in.Description) > 500 || len(in.Category) > 60 {
			errJSON(w, 400, "name (max 120) required")
			return
		}
		if msg := validate(&in); msg != "" {
			errJSON(w, 400, msg)
			return
		}
		me := principalOf(r)
		owner := me.Name
		if id == "" {
			id = newID()
		} else {
			old, ok, _ := s.docs().GetDoc(kind, id)
			if !ok {
				errJSON(w, 404, "not found")
				return
			}
			if old.Owner != me.Name && me.Role != "admin" {
				errJSON(w, 403, "only the owner or an admin may change this")
				return
			}
			owner = old.Owner
		}
		for i := range in.Widgets {
			if in.Widgets[i].ID == "" {
				in.Widgets[i].ID = newID()
			}
		}
		body, _ := json.Marshal(in)
		if err := s.docs().PutDoc(platform.Doc{Kind: kind, ID: id, Owner: owner, Name: in.Name, Body: body}); err != nil {
			errJSON(w, 500, err.Error())
			return
		}
		s.audit(r, kind+".save", id, in.Name)
		writeJSON(w, 200, docOut{in, id, owner, time.Now().UTC(), owner == me.Name})
	}
	mux.HandleFunc("POST "+base, s.need(permWrite, s.needDocs(func(w http.ResponseWriter, r *http.Request) { save(w, r, "") })))
	mux.HandleFunc("PUT "+base+"/{id}", s.need(permWrite, s.needDocs(func(w http.ResponseWriter, r *http.Request) { save(w, r, r.PathValue("id")) })))
	mux.HandleFunc("DELETE "+base+"/{id}", s.need(permWrite, s.needDocs(func(w http.ResponseWriter, r *http.Request) {
		d, ok, _ := s.docs().GetDoc(kind, r.PathValue("id"))
		if !ok {
			errJSON(w, 404, "not found")
			return
		}
		me := principalOf(r)
		if d.Owner != me.Name && me.Role != "admin" {
			errJSON(w, 403, "only the owner or an admin may delete this")
			return
		}
		if err := s.docs().DeleteDoc(kind, d.ID); err != nil {
			errJSON(w, 500, err.Error())
			return
		}
		s.audit(r, kind+".delete", d.ID, d.Name)
		writeJSON(w, 200, map[string]string{"deleted": d.ID})
	})))
}
