package store

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"time"
)

// AggSpec describes a group-by over the events matching a Filter. It backs the Event
// Explorer (histograms, facets), dashboards and KQL "summarize".
type AggSpec struct {
	By     []string // group-by fields: source/host/level/msg or any key of fields
	BinSec int      // >0 adds a leading time-bucket key of this many seconds
	Fn     string   // count (default) | dcount | sum | avg | min | max
	Field  string   // field for dcount/sum/avg/min/max
	Limit  int      // max rows (default 100, max 10000)
	// OrderBy picks the primary sort: "" (time buckets ascending, otherwise value descending),
	// "value", or "key" (the key at KeyIdx; numbers before text). Ties: value descending, then keys.
	OrderBy string
	KeyIdx  int
	Desc    bool
}

// AggRow is one result group. Keys holds the bucket (RFC3339, UTC) when BinSec>0, then the By values.
type AggRow struct {
	Keys  []string `json:"keys"`
	Value float64  `json:"value"`
}

// FieldCount is a field name (or value) with the number of matching events.
type FieldCount struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
}

// Analytics is implemented by every event store.
type Analytics interface {
	Aggregate(ctx context.Context, f Filter, a AggSpec) ([]AggRow, error)
	// FieldNames lists the keys of the free-form fields among matching events, most common first.
	FieldNames(ctx context.Context, f Filter, limit int) ([]FieldCount, error)
}

func (a AggSpec) limit() int {
	if a.Limit <= 0 {
		return 100
	}
	if a.Limit > 10000 {
		return 10000
	}
	return a.Limit
}

// Bucket is one histogram bar.
type Bucket struct {
	T time.Time `json:"t"`
	N int64     `json:"n"`
}

// Histogram counts matching events per bucketSec-second bucket, oldest first.
func Histogram(ctx context.Context, s Analytics, f Filter, bucketSec int) ([]Bucket, error) {
	rows, err := s.Aggregate(ctx, f, AggSpec{BinSec: bucketSec, Limit: 10000})
	if err != nil {
		return nil, err
	}
	out := make([]Bucket, 0, len(rows))
	for _, r := range rows {
		t, err := time.Parse(time.RFC3339, r.Keys[0])
		if err != nil {
			return nil, err
		}
		out = append(out, Bucket{t, int64(r.Value)})
	}
	return out, nil
}

// Facets returns the top n values of one field among matching events.
func Facets(ctx context.Context, s Analytics, f Filter, field string, n int) ([]FieldCount, error) {
	rows, err := s.Aggregate(ctx, f, AggSpec{By: []string{field}, Limit: n})
	if err != nil {
		return nil, err
	}
	out := make([]FieldCount, 0, len(rows))
	for _, r := range rows {
		out = append(out, FieldCount{r.Keys[0], int64(r.Value)})
	}
	return out, nil
}

// ---- Memory implementation ----

func (m *Memory) matching(f Filter) []*Event {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []*Event
	for _, e := range m.events {
		if !f.Since.IsZero() && e.Time.Before(f.Since) {
			continue
		}
		if f.Query == nil || f.Query.Match(e) {
			out = append(out, e)
		}
	}
	return out
}

func num(s string) (float64, bool) {
	v, err := strconv.ParseFloat(s, 64)
	return v, err == nil
}

func (m *Memory) Aggregate(_ context.Context, f Filter, a AggSpec) ([]AggRow, error) {
	type acc struct {
		keys     []string
		n        float64
		seen     map[string]struct{}
		sum      float64
		cnt      float64 // numeric values seen
		min, max float64
		have     bool
	}
	groups := map[string]*acc{}
	var order []string
	for _, e := range m.matching(f) {
		keys := make([]string, 0, len(a.By)+1)
		if a.BinSec > 0 {
			sec := int64(a.BinSec)
			keys = append(keys, time.Unix(e.Time.Unix()/sec*sec, 0).UTC().Format(time.RFC3339))
		}
		for _, b := range a.By {
			keys = append(keys, e.Get(b))
		}
		id := ""
		for _, k := range keys {
			id += strconv.Itoa(len(k)) + ":" + k
		}
		g := groups[id]
		if g == nil {
			g = &acc{keys: keys, seen: map[string]struct{}{}}
			groups[id] = g
			order = append(order, id)
		}
		g.n++
		v := e.Get(a.Field)
		switch a.Fn {
		case "dcount":
			g.seen[v] = struct{}{}
		case "sum", "avg", "min", "max":
			if x, ok := num(v); ok {
				g.sum += x
				g.cnt++
				if !g.have || x < g.min {
					g.min = x
				}
				if !g.have || x > g.max {
					g.max = x
				}
				g.have = true
			}
		}
	}
	rows := make([]AggRow, 0, len(order))
	for _, id := range order {
		g := groups[id]
		var v float64
		switch a.Fn {
		case "dcount":
			v = float64(len(g.seen))
		case "sum":
			v = g.sum
		case "avg":
			if g.cnt > 0 {
				v = g.sum / g.cnt
			}
		case "min":
			v = g.min
		case "max":
			v = g.max
		default:
			v = g.n
		}
		rows = append(rows, AggRow{g.keys, v})
	}
	sort.SliceStable(rows, func(i, j int) bool {
		x, y := rows[i], rows[j]
		switch {
		case a.OrderBy == "value":
			if x.Value != y.Value {
				return (x.Value < y.Value) != a.Desc
			}
		case a.OrderBy == "key" && a.KeyIdx < len(x.Keys):
			if c, kind := compareStrings(x.Keys[a.KeyIdx], y.Keys[a.KeyIdx]); c != 0 {
				if a.Desc && !kind {
					return c > 0
				}
				return c < 0
			}
		case a.OrderBy == "" && a.BinSec > 0:
			if x.Keys[0] != y.Keys[0] {
				return x.Keys[0] < y.Keys[0]
			}
		}
		if x.Value != y.Value {
			return x.Value > y.Value
		}
		return less(x.Keys, y.Keys)
	})
	if len(rows) > a.limit() {
		rows = rows[:a.limit()]
	}
	return rows, nil
}

func less(a, b []string) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

func (m *Memory) FieldNames(_ context.Context, f Filter, limit int) ([]FieldCount, error) {
	counts := map[string]int64{}
	for _, e := range m.matching(f) {
		for k := range e.Fields {
			counts[k]++
		}
	}
	out := make([]FieldCount, 0, len(counts))
	for k, n := range counts {
		out = append(out, FieldCount{k, n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// compareStrings orders numerically when both parse as numbers, numbers before text, else as text.
func compareStrings(x, y string) (cmp int, kindOnly bool) {
	xf, xok := num(x)
	yf, yok := num(y)
	switch {
	case xok && yok:
		if xf < yf {
			return -1, false
		} else if xf > yf {
			return 1, false
		}
		return 0, false
	case xok:
		return -1, true
	case yok:
		return 1, true
	}
	return strings.Compare(x, y), false
}
