package api

import (
	"bufio"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/3tternp/tracewire/internal/ingest"
	"github.com/3tternp/tracewire/internal/logparse"
	"github.com/3tternp/tracewire/internal/platform"
	"github.com/3tternp/tracewire/internal/store"
)

const (
	maxSampleLen   = 8000
	maxSampleLines = 200
	maxRawLines    = 200000
	maxRawBytes    = 32 << 20
)

// Pipe is the live ingest pipeline; a default one is created if none was set.
func (s *Server) Pipe() *ingest.Pipeline {
	s.liveOnce.Do(func() {
		if s.Live == nil {
			s.Live = ingest.NewPipeline(nil)
		}
	})
	return s.Live
}

// IngestLine parses one line from a live channel and stores it (used by the listeners).
func (s *Server) IngestLine(line, channel string) error {
	ev, _ := s.Pipe().Parse(line, channel, time.Now().UTC())
	if strings.TrimSpace(ev.Msg) == "" && len(ev.Fields) <= 1 {
		return nil
	}
	_, _, err := s.Process(ev)
	return err
}

// ReloadParsers rebuilds the user parsers from storage and swaps them in. It is
// called at start-up and after every save or delete, so changes apply to the very
// next line without a restart.
func (s *Server) ReloadParsers() error {
	ps, err := s.loadUserParsers()
	if err != nil {
		return err
	}
	return s.Pipe().Reg.SetUser(ps)
}

func (s *Server) loadUserParsers() ([]logparse.Parser, error) {
	var out []logparse.Parser
	if d := s.docs(); d != nil {
		docs, err := d.ListDocs("parser")
		if err != nil {
			return nil, err
		}
		for _, doc := range docs {
			var p logparse.Parser
			if json.Unmarshal(doc.Body, &p) == nil {
				p.ID = doc.ID
				out = append(out, p)
			}
		}
	} else {
		s.memParsers.Lock()
		for _, p := range s.memParsers.m {
			out = append(out, p)
		}
		s.memParsers.Unlock()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (s *Server) saveUserParser(owner string, p logparse.Parser) error {
	if d := s.docs(); d != nil {
		body, _ := json.Marshal(p)
		return d.PutDoc(platform.Doc{Kind: "parser", ID: p.ID, Owner: owner, Name: p.Name, Body: body})
	}
	s.memParsers.Lock()
	defer s.memParsers.Unlock()
	if s.memParsers.m == nil {
		s.memParsers.m = map[string]logparse.Parser{}
	}
	s.memParsers.m[p.ID] = p
	return nil
}

func (s *Server) deleteUserParser(id string) error {
	if d := s.docs(); d != nil {
		return d.DeleteDoc("parser", id)
	}
	s.memParsers.Lock()
	delete(s.memParsers.m, id)
	s.memParsers.Unlock()
	return nil
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(v) != nil {
		errJSON(w, 400, "bad JSON")
		return false
	}
	return true
}

func sampleLines(text string) []string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		if l = strings.TrimRight(l, "\r"); strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
		if len(out) >= maxSampleLines {
			break
		}
	}
	return out
}

func (s *Server) registerParsers(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/parsers", s.need(permRead, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"parsers": s.Pipe().Reg.List()})
	}))

	mux.HandleFunc("POST /api/parsers/tokenize", s.need(permRead, func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Sample string `json:"sample"`
		}
		if !decode(w, r, &in) {
			return
		}
		if len(in.Sample) > maxSampleLen {
			errJSON(w, 400, "sample line too long")
			return
		}
		writeJSON(w, 200, map[string]any{"tokens": logparse.Tokenize(strings.TrimSpace(in.Sample))})
	}))

	mux.HandleFunc("POST /api/parsers/build", s.need(permRead, func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Sample     string               `json:"sample"`
			Selections []logparse.Selection `json:"selections"`
			Loose      bool                 `json:"loose"`
		}
		if !decode(w, r, &in) {
			return
		}
		line := strings.TrimSpace(in.Sample)
		pat, err := logparse.Build(line, in.Selections, in.Loose)
		if err != nil {
			errJSON(w, 400, err.Error())
			return
		}
		tf := ""
		toks := logparse.Tokenize(line)
		for _, sel := range in.Selections {
			if sel.Name == "time" && sel.From >= 0 && sel.To < len(toks) {
				var b strings.Builder
				for _, t := range toks[sel.From : sel.To+1] {
					b.WriteString(t.Text)
				}
				tf = logparse.GuessTimeFormat(b.String())
			}
		}
		writeJSON(w, 200, map[string]any{"pattern": pat, "time_format": tf})
	}))

	mux.HandleFunc("POST /api/parsers/test", s.need(permRead, func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Parser  logparse.Parser `json:"parser"`
			Samples string          `json:"samples"`
		}
		if !decode(w, r, &in) {
			return
		}
		if in.Parser.ID == "" {
			in.Parser.ID = "test"
		}
		res, err := logparse.Test(in.Parser, sampleLines(in.Samples), time.Now().UTC())
		if err != nil {
			errJSON(w, 400, err.Error())
			return
		}
		matched := 0
		for _, x := range res {
			if x.Matched {
				matched++
			}
		}
		writeJSON(w, 200, map[string]any{"results": res, "matched": matched, "total": len(res)})
	}))

	mux.HandleFunc("PUT /api/parsers/{id}", s.need(permWrite, func(w http.ResponseWriter, r *http.Request) {
		var p logparse.Parser
		if !decode(w, r, &p) {
			return
		}
		p.ID = r.PathValue("id")
		p.Builtin = false
		p.Name = strings.TrimSpace(p.Name)
		if p.Name == "" || len(p.Name) > 120 {
			errJSON(w, 400, "name (max 120) required")
			return
		}
		for _, b := range s.Pipe().Reg.List() {
			if b.Builtin && b.ID == p.ID {
				errJSON(w, 400, "that id belongs to a built-in parser")
				return
			}
		}
		if err := p.Compile(); err != nil {
			errJSON(w, 400, err.Error())
			return
		}
		if err := s.saveUserParser(principalOf(r).Name, p); err != nil {
			errJSON(w, 500, err.Error())
			return
		}
		if err := s.ReloadParsers(); err != nil {
			errJSON(w, 500, err.Error())
			return
		}
		s.audit(r, "parser.save", p.ID, p.Name)
		writeJSON(w, 200, map[string]any{"ok": true, "active": true})
	}))

	mux.HandleFunc("DELETE /api/parsers/{id}", s.need(permWrite, func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if err := s.deleteUserParser(id); err != nil {
			errJSON(w, 500, err.Error())
			return
		}
		if err := s.ReloadParsers(); err != nil {
			errJSON(w, 500, err.Error())
			return
		}
		s.audit(r, "parser.delete", id, "")
		writeJSON(w, 200, map[string]bool{"ok": true})
	}))

	// Raw text lines from any shipper (curl, rsyslog omhttp, Fluent Bit, a script).
	mux.HandleFunc("POST /api/ingest/raw", s.need(permIngest, func(w http.ResponseWriter, r *http.Request) {
		channel := r.URL.Query().Get("channel")
		if channel == "" {
			channel = "http-raw"
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxRawBytes)
		sc := bufio.NewScanner(r.Body)
		sc.Buffer(make([]byte, 1<<20), 4<<20)
		now := time.Now().UTC()
		var batch []store.Event
		via := map[string]int{}
		type preview struct {
			store.Event
			Via string `json:"via"`
		}
		var prev []preview
		for sc.Scan() && len(batch) < maxRawLines {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			ev, v := s.Pipe().Parse(line, channel, now)
			if src := r.URL.Query().Get("source"); src != "" {
				ev.Source = src
			}
			via[v]++
			batch = append(batch, ev)
		}
		if err := sc.Err(); err != nil {
			errJSON(w, 400, err.Error())
			return
		}
		saved, err := s.processBatch(batch, true)
		if err != nil {
			errJSON(w, 500, err.Error())
			return
		}
		for i, e := range saved {
			if i >= 10 {
				break
			}
			prev = append(prev, preview{*e, e.Fields["via"]})
		}
		writeJSON(w, 202, map[string]any{"accepted": len(saved), "via": via, "events": prev})
	}))

	mux.HandleFunc("GET /api/live", s.need(permRead, func(w http.ResponseWriter, r *http.Request) {
		ls, cs := s.Pipe().Status()
		sort.Slice(ls, func(i, j int) bool { return ls[i].Name < ls[j].Name })
		sort.Slice(cs, func(i, j int) bool { return cs[i].Channel < cs[j].Channel })
		writeJSON(w, 200, map[string]any{"listeners": ls, "channels": cs})
	}))
}
