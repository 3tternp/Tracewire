package api

import (
	"context"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/3tternp/tracewire/internal/importer"
	"github.com/3tternp/tracewire/internal/intel"
	"github.com/3tternp/tracewire/internal/ocsf"
	"github.com/3tternp/tracewire/internal/rules"
	"github.com/3tternp/tracewire/internal/store"
)

// One-click analysis: detect the format, parse and store the file, summarise it
// (OCSF classes, top entities, timeline, process chains, alerts) and check every
// public indicator in it against the local OSINT feeds and any ready API source.

const (
	analyzeKeep     = 300000 // events kept in memory for the summary
	analyzeOCSF     = 20000  // events sampled for the OCSF class breakdown
	analyzeIOCs     = 30     // indicators checked
	analyzeAPIIOCs  = 8      // indicators also sent to API sources
	analyzeAPILimit = 12 * time.Second
)

type countRow struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type apiHit struct {
	Source  string `json:"source"`
	Status  int    `json:"status,omitempty"`
	Error   string `json:"error,omitempty"`
	Snippet string `json:"snippet,omitempty"`
}

// IOCVerdict is the OSINT result for one indicator found in the file.
type IOCVerdict struct {
	Type    string   `json:"type"`
	Value   string   `json:"value"`
	Events  int      `json:"events"`
	Verdict string   `json:"verdict"` // listed | no-match
	Feeds   []string `json:"feeds"`   // local feeds that list it
	Pivots  int      `json:"pivots"`  // analyst links available
	APIs    []apiHit `json:"apis,omitempty"`
	Links   []string `json:"links,omitempty"` // first few pivot URLs
}

func top(m map[string]int, n int) []countRow {
	out := make([]countRow, 0, len(m))
	for k, v := range m {
		out = append(out, countRow{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func (s *Server) handleAnalyze(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	opts := importer.Options{Format: q.Get("format"), Source: q.Get("source"), Host: q.Get("host")}
	if y, err := strconv.Atoi(q.Get("year")); err == nil {
		opts.Year = y
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxImportBytes)

	var (
		results []importer.Result
		kept    []*store.Event
		total   int
		batch   []store.Event
		ferr    error
	)
	flush := func() {
		if len(batch) == 0 || ferr != nil {
			batch = batch[:0]
			return
		}
		saved, err := s.processBatch(batch, true)
		ferr = err
		for _, e := range saved {
			if len(kept) < analyzeKeep {
				kept = append(kept, e)
			}
		}
		total += len(saved)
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
			errJSON(w, 400, err.Error())
			return
		}
		for {
			part, err := mr.NextPart()
			if err != nil {
				break
			}
			if part.FileName() != "" {
				run(part.FileName(), part)
			}
		}
	} else {
		name := q.Get("filename")
		if name == "" {
			name = "upload"
		}
		run(name, r.Body)
	}
	if ferr != nil {
		errJSON(w, 500, "store error: "+ferr.Error())
		return
	}

	// ---- summary of what was parsed ----
	hosts, users, ips, levels, sources, classes := map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}
	var times []int64
	ids := make(map[uint64]bool, len(kept))
	type key struct{ t, v string }
	iocCount := map[key]int{}
	for i, e := range kept {
		ids[e.ID] = true
		times = append(times, e.Time.Unix())
		if e.Host != "" {
			hosts[e.Host]++
		}
		if u := first(e.Fields, "user", "username"); u != "" {
			users[u]++
		}
		if ip := first(e.Fields, "src_ip", "ip"); ip != "" {
			ips[ip]++
		}
		if e.Level != "" {
			levels[e.Level]++
		}
		sources[e.Source]++
		if i < analyzeOCSF {
			if o := ocsf.FromEvent(e); o != nil {
				if n, _ := o["class_name"].(string); n != "" {
					classes[n]++
				}
			}
		}
		var sb strings.Builder
		sb.WriteString(e.Msg)
		for k, v := range e.Fields {
			if !strings.HasPrefix(k, "ioc.") && !strings.HasPrefix(k, "ti.") && !strings.HasPrefix(k, "import.") {
				sb.WriteByte(' ')
				sb.WriteString(v)
			}
		}
		seen := map[key]bool{}
		for _, x := range intel.ExtractIOCs(sb.String()) {
			if x.Type == intel.TypeIP && !intel.PublicIP(x.Value) {
				continue
			}
			k := key{x.Type, x.Value}
			if !seen[k] {
				seen[k] = true
				iocCount[k]++
			}
		}
	}

	var from, to time.Time
	var timeline []map[string]any
	if len(times) > 0 {
		lo, hi := times[0], times[0]
		for _, t := range times {
			if t < lo {
				lo = t
			}
			if t > hi {
				hi = t
			}
		}
		from, to = time.Unix(lo, 0).UTC(), time.Unix(hi, 0).UTC()
		step := int64(pickBucket(int(hi - lo)))
		b := map[int64]int{}
		for _, t := range times {
			b[t/step*step]++
		}
		for t := lo / step * step; t <= hi; t += step {
			timeline = append(timeline, map[string]any{"t": time.Unix(t, 0).UTC(), "n": b[t]})
		}
	}

	var alerts []*rules.Alert
	for _, a := range s.Engine.Alerts() {
		for _, id := range a.EventIDs {
			if ids[id] {
				alerts = append(alerts, a)
				break
			}
		}
	}
	refs := map[uint64][]alertRef{}
	for _, a := range alerts {
		for _, id := range a.EventIDs {
			refs[id] = append(refs[id], alertRef{a.Name, a.Severity})
		}
	}
	chains := buildChains(kept, refs, false)
	multi := []ChainTree{}
	for _, c := range chains {
		if c.Nodes > 1 {
			multi = append(multi, c)
		}
	}
	if len(multi) > 5 {
		multi = multi[:5]
	}

	verdicts := s.checkIOCs(r.Context(), iocCount2(iocCount, func(k key) (string, string) { return k.t, k.v }))

	audit := strconv.Itoa(len(results)) + " file(s), " + strconv.Itoa(total) + " events"
	s.audit(r, "analyze", opts.Source, audit)
	flagged := 0
	for _, v := range verdicts {
		if v.Verdict == "listed" {
			flagged++
		}
	}
	if alerts == nil {
		alerts = []*rules.Alert{}
	}
	writeJSON(w, 200, map[string]any{
		"files": results, "events": total, "analysed": len(kept), "from": from, "to": to, "timeline": timeline,
		"classes": top(classes, 12), "sources": top(sources, 8), "levels": top(levels, 8),
		"hosts": top(hosts, 10), "users": top(users, 10), "ips": top(ips, 10),
		"alerts": alerts, "chains": multi,
		"iocs": verdicts, "iocs_flagged": flagged,
		"osint": map[string]any{"feed_indicators": s.indexSize(), "sources": s.catalogSize()},
	})
}

type iocIn struct {
	t, v string
	n    int
}

func iocCount2[K comparable](m map[K]int, f func(K) (string, string)) []iocIn {
	out := make([]iocIn, 0, len(m))
	for k, n := range m {
		t, v := f(k)
		out = append(out, iocIn{t, v, n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].n != out[j].n {
			return out[i].n > out[j].n
		}
		return out[i].v < out[j].v
	})
	return out
}

func (s *Server) indexSize() int {
	if s.Index == nil {
		return 0
	}
	return s.Index.Size()
}

func (s *Server) catalogSize() int {
	if s.Catalog == nil {
		return 0
	}
	return len(s.Catalog.Sources)
}

// checkIOCs looks each indicator up in the local OSINT feeds, lists the analyst
// pivots, and runs API sources that are ready (no key needed or key present) for
// the most frequent ones. Local feed hits decide the verdict.
func (s *Server) checkIOCs(ctx context.Context, in []iocIn) []IOCVerdict {
	if len(in) > analyzeIOCs {
		in = in[:analyzeIOCs]
	}
	out := make([]IOCVerdict, len(in))
	for i, x := range in {
		v := IOCVerdict{Type: x.t, Value: x.v, Events: x.n, Verdict: "no-match", Feeds: []string{}}
		if s.Catalog != nil {
			l := intel.Resolve(s.Catalog, s.Index, x.v)
			v.Feeds = append(v.Feeds[:0], l.Hits...)
			v.Pivots = len(l.Pivots)
			for j, p := range l.Pivots {
				if j < 4 {
					v.Links = append(v.Links, p.Name+"|"+p.URL)
				}
			}
		}
		if len(v.Feeds) > 0 {
			v.Verdict = "listed"
		}
		out[i] = v
	}
	if s.Catalog == nil {
		return out
	}
	actx, cancel := context.WithTimeout(ctx, analyzeAPILimit)
	defer cancel()
	var wg sync.WaitGroup
	for i := range out {
		if i >= analyzeAPIIOCs {
			break
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for _, r := range intel.RunAPIs(actx, s.Catalog, s.HTTP, out[i].Value, nil) {
				h := apiHit{Source: r.Name, Status: r.Status, Error: r.Error}
				if r.Error == "" && len(r.Body) > 0 {
					h.Snippet = strings.TrimSpace(r.Body)
					if len(h.Snippet) > 240 {
						h.Snippet = h.Snippet[:240] + "…"
					}
				}
				out[i].APIs = append(out[i].APIs, h)
			}
		}(i)
	}
	wg.Wait()
	// listed first, then by frequency
	sort.SliceStable(out, func(a, b int) bool {
		la, lb := out[a].Verdict == "listed", out[b].Verdict == "listed"
		return la && !lb
	})
	return out
}
