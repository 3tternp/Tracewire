package intel

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Pivot is a ready-to-open analyst link for an indicator.
type Pivot struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Category string `json:"category"`
	URL      string `json:"url"`
}

// Lookup is the offline view of one indicator: local feed hits plus every pivot
// link and API source that can be run for it.
type Lookup struct {
	IOC      string   `json:"ioc"`
	Type     string   `json:"type"`
	Hits     []string `json:"hits"`
	Pivots   []Pivot  `json:"pivots"`
	APIs     []APIRef `json:"apis"`
	Normaliz string   `json:"normalized"`
}

type APIRef struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	NeedsKey bool   `json:"needs_key"`
	Ready    bool   `json:"ready"` // key present or not required
}

// Resolve classifies ioc and gathers local hits, pivot links and runnable APIs.
func Resolve(c *Catalog, x *Index, ioc string) Lookup {
	t := TypeOf(ioc)
	l := Lookup{IOC: ioc, Type: t}
	if t == "" {
		return l
	}
	n := Normalize(t, ioc)
	l.Normaliz = n
	if x != nil {
		l.Hits = x.Lookup(t, n)
	}
	for _, s := range c.Sources {
		if !s.Handles(t) {
			continue
		}
		switch s.Kind {
		case KindPivot:
			l.Pivots = append(l.Pivots, Pivot{s.ID, s.Name, s.Category, Expand(s.URL, n)})
		case KindAPI:
			l.APIs = append(l.APIs, APIRef{s.ID, s.Name, s.KeyRequired(), s.KeyAvailable()})
		}
	}
	return l
}

// APIResult is the outcome of running one API source.
type APIResult struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status int    `json:"status,omitempty"`
	Body   string `json:"body,omitempty"`
	Error  string `json:"error,omitempty"`
}

// RunAPIs executes the API sources for ioc whose keys are available (or not needed).
// ids restricts the run to specific sources; empty means all ready ones.
func RunAPIs(ctx context.Context, c *Catalog, cl *http.Client, ioc string, ids []string) []APIResult {
	t := TypeOf(ioc)
	n := Normalize(t, ioc)
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	var todo []Source
	for _, s := range c.Sources {
		if s.Kind != KindAPI || !s.Handles(t) || !s.KeyAvailable() {
			continue
		}
		if len(want) > 0 && !want[s.ID] {
			continue
		}
		todo = append(todo, s)
	}
	if cl == nil {
		cl = &http.Client{Timeout: 10 * time.Second}
	}
	out := make([]APIResult, len(todo))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, s := range todo {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, s Source) {
			defer wg.Done()
			defer func() { <-sem }()
			out[i] = runOne(ctx, cl, s, n)
		}(i, s)
	}
	wg.Wait()
	return out
}

func runOne(ctx context.Context, cl *http.Client, s Source, ioc string) APIResult {
	r := APIResult{ID: s.ID, Name: s.Name}
	req, err := http.NewRequestWithContext(ctx, "GET", Expand(s.URL, ioc), nil)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	req.Header.Set("User-Agent", "tracewire-intel/1.0")
	req.Header.Set("Accept", "application/json, text/plain")
	if strings.Contains(s.Note, "application/dns-json") {
		req.Header.Set("Accept", "application/dns-json")
	}
	if s.Auth != nil && s.Auth.Header != "" {
		req.Header.Set(s.Auth.Header, s.Auth.Prefix+getenv(s.Auth.Env))
	}
	resp, err := cl.Do(req)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	r.Status, r.Body = resp.StatusCode, string(b)
	if resp.StatusCode >= 400 {
		r.Error = resp.Status
	}
	return r
}
