package api

import (
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/3tternp/tracewire/internal/store"
)

// ChainNode is one process in a reconstructed execution chain.
type ChainNode struct {
	Key      string       `json:"key"`
	Host     string       `json:"host"`
	PID      string       `json:"pid"`
	PPID     string       `json:"ppid,omitempty"`
	Process  string       `json:"process"`
	Cmd      string       `json:"cmd,omitempty"`
	User     string       `json:"user,omitempty"`
	Time     time.Time    `json:"time"`
	Events   int          `json:"events"`
	EventIDs []string     `json:"event_ids"`
	Alerts   []string     `json:"alerts,omitempty"` // names of alerts that fired on this process
	Severity string       `json:"severity,omitempty"`
	Children []*ChainNode `json:"children"`
}

// ChainTree is a whole chain from its entry process down.
type ChainTree struct {
	Host     string     `json:"host"`
	Root     *ChainNode `json:"root"`
	Nodes    int        `json:"nodes"`
	Alerts   int        `json:"alerts"`
	Severity string     `json:"severity,omitempty"`
	Start    time.Time  `json:"start"`
}

var sevRank = map[string]int{"": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

func first(f map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := f[k]; v != "" {
			return v
		}
	}
	return ""
}

// buildChains links process events (pid/ppid fields) into per-host trees and
// marks the processes that triggered alerts. Trees without alerts rank last.
func buildChains(evs []*store.Event, alerts map[uint64][]alertRef, onlyAlerted bool) []ChainTree {
	nodes := map[string]*ChainNode{}
	for _, e := range evs {
		pid := first(e.Fields, "pid", "ProcessId", "process_id")
		if pid == "" {
			continue
		}
		key := e.Host + "/" + pid
		n := nodes[key]
		if n == nil {
			n = &ChainNode{Key: key, Host: e.Host, PID: pid, Time: e.Time, Children: []*ChainNode{}}
			nodes[key] = n
		}
		if p := first(e.Fields, "ppid", "ParentProcessId", "parent_pid"); p != "" && n.PPID == "" {
			n.PPID = p
		}
		if v := first(e.Fields, "process", "process_name", "Image", "image", "exe"); v != "" && n.Process == "" {
			n.Process = v
		}
		if v := first(e.Fields, "cmd", "cmdline", "command_line", "CommandLine"); v != "" && n.Cmd == "" {
			n.Cmd = v
		}
		if v := first(e.Fields, "user", "username", "User"); v != "" && n.User == "" {
			n.User = v
		}
		if e.Time.Before(n.Time) {
			n.Time = e.Time
		}
		n.Events++
		if len(n.EventIDs) < 50 {
			n.EventIDs = append(n.EventIDs, uitoa(e.ID))
		}
		for _, a := range alerts[e.ID] {
			dup := false
			for _, x := range n.Alerts {
				dup = dup || x == a.name
			}
			if !dup {
				n.Alerts = append(n.Alerts, a.name)
			}
			if sevRank[strings.ToLower(a.sev)] > sevRank[strings.ToLower(n.Severity)] {
				n.Severity = a.sev
			}
		}
	}
	var roots []*ChainNode
	for _, n := range nodes {
		if n.Process == "" {
			n.Process = "pid " + n.PID
		}
		if p := nodes[n.Host+"/"+n.PPID]; p != nil && p != n && n.PPID != "" {
			p.Children = append(p.Children, n)
		} else {
			roots = append(roots, n)
		}
	}
	var out []ChainTree
	for _, r := range roots {
		t := ChainTree{Host: r.Host, Root: r, Start: r.Time}
		seen := map[*ChainNode]bool{}
		var walk func(n *ChainNode)
		walk = func(n *ChainNode) {
			if seen[n] { // defensive: pid reuse can create cycles
				return
			}
			seen[n] = true
			sort.Slice(n.Children, func(i, j int) bool { return n.Children[i].Time.Before(n.Children[j].Time) })
			t.Nodes++
			if len(n.Alerts) > 0 {
				t.Alerts += len(n.Alerts)
			}
			if sevRank[strings.ToLower(n.Severity)] > sevRank[strings.ToLower(t.Severity)] {
				t.Severity = n.Severity
			}
			kids := n.Children[:0]
			for _, c := range n.Children {
				if !seen[c] {
					kids = append(kids, c)
				}
			}
			n.Children = kids
			for _, c := range n.Children {
				walk(c)
			}
		}
		walk(r)
		if onlyAlerted && t.Alerts == 0 {
			continue
		}
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := sevRank[strings.ToLower(out[i].Severity)], sevRank[strings.ToLower(out[j].Severity)]
		if a != b {
			return a > b
		}
		if out[i].Nodes != out[j].Nodes {
			return out[i].Nodes > out[j].Nodes
		}
		return out[i].Start.After(out[j].Start)
	})
	return out
}

type alertRef struct{ name, sev string }

func uitoa(v uint64) string {
	var b [20]byte
	i := len(b)
	for {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
		if v == 0 {
			return string(b[i:])
		}
	}
}

func (s *Server) registerChain(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/chains", s.need(permRead, func(w http.ResponseWriter, r *http.Request) {
		f, err := filterFrom(r, 1440)
		if err != nil {
			errJSON(w, 400, err.Error())
			return
		}
		f.Limit = 10000
		evs, err := s.Store.Search(r.Context(), f)
		if err != nil {
			errJSON(w, 500, err.Error())
			return
		}
		refs := map[uint64][]alertRef{}
		for _, a := range s.Engine.Alerts() {
			for _, id := range a.EventIDs {
				refs[id] = append(refs[id], alertRef{a.Name, a.Severity})
			}
		}
		trees := buildChains(evs, refs, r.URL.Query().Get("alerted") == "1")
		if trees == nil {
			trees = []ChainTree{}
		}
		if len(trees) > 100 {
			trees = trees[:100]
		}
		writeJSON(w, 200, map[string]any{"chains": trees, "scanned": len(evs)})
	}))
}
