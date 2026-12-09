// Package kql implements a Kusto-style query language over Tracewire events:
//
//	events
//	| where level in ("error","crit") and time > ago(1h) and msg contains "failed"
//	| summarize count() by host, bin(time, 5m)
//	| order by count_ desc
//	| take 20
//
// Stages: where, project, order by / sort by, take / limit, top N by, summarize, count, distinct.
// where-stages compile to parameterised ClickHouse SQL (and an equivalent in-memory matcher);
// summarize runs as a ClickHouse GROUP BY. Everything after summarize, and project/order/take on
// raw events, runs over at most MaxScan of the newest matching events.
package kql

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/3tternp/tracewire/internal/store"
)

const (
	MaxScan    = 10000 // newest events fetched for non-aggregate pipelines
	MaxRows    = 5000
	timeLayout = "2006-01-02T15:04:05.000Z"
)

type sortKey struct {
	col  string
	desc bool
}

type summ struct {
	fn, field, name string
	by              []string
	binSec          int
	binName         string
	distinct        bool
}

// Plan is a parsed query.
type Plan struct {
	Table   string
	where   expr
	summ    *summ
	project []string
	order   []sortKey
	take    int
	hasTake bool
	topBy   *sortKey
}

// Result is a tabular result.
type Result struct {
	Columns   []string            `json:"columns"`
	Rows      []map[string]string `json:"rows"`
	Total     int                 `json:"total"`
	Truncated bool                `json:"truncated,omitempty"`
	Mode      string              `json:"mode"` // events | aggregate
	Ms        int64               `json:"execution_ms"`
}

var defaultCols = []string{"time", "host", "source", "level", "msg"}

var stageWords = map[string]bool{"where": true, "project": true, "order": true, "sort": true, "take": true, "limit": true,
	"top": true, "summarize": true, "count": true, "distinct": true}

// Parse compiles a KQL string. now fixes ago() so the plan is deterministic.
func Parse(text string, now time.Time) (*Plan, error) {
	parts, err := splitPipes(text)
	if err != nil {
		return nil, err
	}
	pl := &Plan{}
	for i, raw := range parts {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			if i == 0 && len(parts) > 1 {
				continue
			}
			return nil, fmt.Errorf("empty stage")
		}
		toks, err := lex(raw)
		if err != nil {
			return nil, err
		}
		p := &parser{toks: toks, now: now.UTC()}
		if i == 0 && toks[0].kind == "ident" && !stageWords[strings.ToLower(toks[0].val)] {
			if len(toks) != 2 { // table name + eof
				return nil, fmt.Errorf("unknown table or stage %q: start with a table name (e.g. events) or a stage such as where", toks[0].val)
			}
			pl.Table = toks[0].val
			continue
		}
		if err := pl.stage(p); err != nil {
			return nil, fmt.Errorf("%s: %v", strings.Fields(raw)[0], err)
		}
	}
	return pl, nil
}

func (pl *Plan) stage(p *parser) error {
	t := p.next()
	if t.kind != "ident" {
		return fmt.Errorf("expected a stage name")
	}
	switch strings.ToLower(t.val) {
	case "where":
		x, err := p.parseOr()
		if err != nil {
			return err
		}
		if p.peek().kind != "eof" {
			return fmt.Errorf("unexpected %q", p.peek().val)
		}
		if pl.summ != nil || pl.project != nil || pl.order != nil || pl.hasTake {
			return fmt.Errorf("where must come before summarize/project/order/take")
		}
		if pl.where == nil {
			pl.where = x
		} else {
			pl.where = andExpr{pl.where, x}
		}
	case "project":
		cols, err := p.nameList()
		if err != nil {
			return err
		}
		pl.project = cols
	case "distinct":
		cols, err := p.nameList()
		if err != nil {
			return err
		}
		pl.summ = &summ{fn: "count", by: cols, name: "count_", distinct: true}
	case "order", "sort":
		if p.isWord("by") {
			p.next()
		}
		for {
			n := p.next()
			if n.kind != "ident" {
				return fmt.Errorf("expected a column name")
			}
			k := sortKey{col: n.val, desc: true}
			if p.isWord("asc") {
				p.next()
				k.desc = false
			} else if p.isWord("desc") {
				p.next()
			}
			pl.order = append(pl.order, k)
			if !p.eatOp(",") {
				break
			}
		}
	case "take", "limit":
		n, err := p.intArg()
		if err != nil {
			return err
		}
		pl.take, pl.hasTake = n, true
	case "top":
		n, err := p.intArg()
		if err != nil {
			return err
		}
		pl.take, pl.hasTake = n, true
		if p.isWord("by") {
			p.next()
			c := p.next()
			if c.kind != "ident" {
				return fmt.Errorf("expected a column after by")
			}
			k := sortKey{col: c.val, desc: true}
			if p.isWord("asc") {
				p.next()
				k.desc = false
			} else if p.isWord("desc") {
				p.next()
			}
			pl.order = []sortKey{k}
		}
	case "count":
		pl.summ = &summ{fn: "count", name: "count_"}
	case "summarize":
		s, err := p.summarize()
		if err != nil {
			return err
		}
		pl.summ = s
	default:
		return fmt.Errorf("unknown stage %q", t.val)
	}
	if p.peek().kind != "eof" {
		return fmt.Errorf("unexpected %q", p.peek().val)
	}
	return nil
}

func (p *parser) intArg() (int, error) {
	t := p.next()
	n, err := strconv.Atoi(t.val)
	if t.kind != "num" || err != nil || n < 0 {
		return 0, fmt.Errorf("expected a non-negative whole number")
	}
	return n, nil
}

func (p *parser) nameList() ([]string, error) {
	var out []string
	for {
		t := p.next()
		if t.kind != "ident" {
			return nil, fmt.Errorf("expected a column name")
		}
		out = append(out, t.val)
		if !p.eatOp(",") {
			return out, nil
		}
	}
}

func (p *parser) summarize() (*summ, error) {
	s := &summ{fn: "count"}
	// optional alias:  name = fn(args)
	if p.toks[p.i].kind == "ident" && p.toks[p.i+1].kind == "op" && p.toks[p.i+1].val == "=" {
		s.name = p.next().val
		p.next()
	}
	f := p.next()
	if f.kind != "ident" {
		return nil, fmt.Errorf("expected an aggregate like count() or dcount(field)")
	}
	s.fn = strings.ToLower(f.val)
	switch s.fn {
	case "count", "dcount", "sum", "avg", "min", "max":
	default:
		return nil, fmt.Errorf("unknown aggregate %q (count, dcount, sum, avg, min, max)", f.val)
	}
	if !p.eatOp("(") {
		return nil, fmt.Errorf("%s needs ()", s.fn)
	}
	if s.fn != "count" {
		a := p.next()
		if a.kind != "ident" {
			return nil, fmt.Errorf("%s needs a field", s.fn)
		}
		s.field = canon(a.val)
	}
	if !p.eatOp(")") {
		return nil, fmt.Errorf("missing ) in %s(", s.fn)
	}
	if s.name == "" {
		s.name = s.fn + "_"
		if s.field != "" {
			s.name += s.field
		}
	}
	if p.isWord("by") {
		p.next()
		for {
			t := p.next()
			if t.kind != "ident" {
				return nil, fmt.Errorf("expected a group-by column")
			}
			if strings.EqualFold(t.val, "bin") {
				if !p.eatOp("(") {
					return nil, fmt.Errorf("bin needs (time, 5m)")
				}
				ft := p.next()
				if canon(ft.val) != "time" {
					return nil, fmt.Errorf("bin() works on time only")
				}
				if !p.eatOp(",") {
					return nil, fmt.Errorf("bin needs a duration")
				}
				d := p.next()
				dur, err := parseDuration(d.val)
				if err != nil || dur < time.Second {
					return nil, fmt.Errorf("bad bin size %q", d.val)
				}
				if !p.eatOp(")") {
					return nil, fmt.Errorf("missing ) after bin(")
				}
				if s.binSec > 0 {
					return nil, fmt.Errorf("only one bin() allowed")
				}
				s.binSec, s.binName = int(dur/time.Second), "time"
			} else {
				s.by = append(s.by, canon(t.val))
			}
			if !p.eatOp(",") {
				break
			}
		}
	}
	return s, nil
}

// Run executes a plan.
func (pl *Plan) Run(ctx context.Context, st store.Store) (*Result, error) {
	start := time.Now()
	f := store.Filter{}
	if pl.where != nil {
		f.Query = Query{pl.where}
	}
	var res *Result
	var err error
	if pl.summ != nil {
		res, err = pl.runAggregate(ctx, st, f)
	} else {
		res, err = pl.runEvents(ctx, st, f)
	}
	if err != nil {
		return nil, err
	}
	res.Ms = time.Since(start).Milliseconds()
	return res, nil
}

func (pl *Plan) runEvents(ctx context.Context, st store.Store, f store.Filter) (*Result, error) {
	// With an order by, sorting and the take limit happen in the store, so they are exact over
	// every matching event. Without one, the newest events are returned.
	capRows := MaxScan
	if len(pl.order) > 0 {
		capRows = MaxRows
		for _, k := range pl.order {
			f.Order = append(f.Order, store.Sort{Field: canon(k.col), Desc: k.desc})
		}
	}
	limit := capRows
	if pl.hasTake && pl.take < limit {
		limit = pl.take
	}
	if limit == 0 {
		return &Result{Columns: pl.columns(), Rows: []map[string]string{}, Mode: "events"}, nil
	}
	f.Limit = limit
	evs, err := st.Search(ctx, f)
	if err != nil {
		return nil, err
	}
	rows := make([]map[string]string, len(evs))
	for i, e := range evs {
		m := map[string]string{"time": e.Time.UTC().Format(timeLayout), "host": e.Host, "source": e.Source, "level": e.Level, "msg": e.Msg, "id": strconv.FormatUint(e.ID, 10)}
		for k, v := range e.Fields {
			if _, taken := m[k]; !taken {
				m[k] = v
			}
		}
		rows[i] = m
	}
	truncated := len(evs) == capRows && limit == capRows // cut by the cap, not by the query's own take
	return finish(pl, &Result{Columns: pl.columns(), Rows: rows, Mode: "events", Truncated: truncated}), nil
}

func (pl *Plan) columns() []string {
	if len(pl.project) > 0 {
		out := make([]string, len(pl.project))
		for i, c := range pl.project {
			out[i] = canon(c)
		}
		return out
	}
	return defaultCols
}

func (pl *Plan) runAggregate(ctx context.Context, st store.Store, f store.Filter) (*Result, error) {
	s := pl.summ
	spec := store.AggSpec{By: s.by, BinSec: s.binSec, Fn: s.fn, Field: s.field, Limit: 10000}
	// A single order-by key and/or take is applied by the store, so the top N is exact across
	// all groups rather than among the first 10,000.
	keys := []string{}
	if s.binSec > 0 {
		keys = append(keys, s.binName)
	}
	keys = append(keys, s.by...)
	pushed := false
	if len(pl.order) == 1 {
		o, c := pl.order[0], canon(pl.order[0].col)
		if c == s.name && !s.distinct {
			spec.OrderBy, spec.Desc, pushed = "value", o.desc, true
		} else {
			for i, k := range keys {
				if k == c {
					spec.OrderBy, spec.KeyIdx, spec.Desc, pushed = "key", i, o.desc, true
					break
				}
			}
		}
	}
	if pl.hasTake && (pushed || len(pl.order) == 0) && pl.take < spec.Limit {
		spec.Limit = pl.take
	}
	rows, err := st.Aggregate(ctx, f, spec)
	if err != nil {
		return nil, err
	}
	var cols []string
	if s.binSec > 0 {
		cols = append(cols, s.binName)
	}
	cols = append(cols, s.by...)
	if !s.distinct {
		cols = append(cols, s.name)
	}
	out := make([]map[string]string, len(rows))
	for i, r := range rows {
		m := map[string]string{}
		for j, k := range r.Keys {
			m[cols[j]] = k
		}
		if !s.distinct {
			m[s.name] = strconv.FormatFloat(r.Value, 'f', -1, 64)
		}
		out[i] = m
	}
	res := &Result{Columns: cols, Rows: out, Mode: "aggregate", Truncated: len(rows) == 10000 && spec.Limit == 10000}
	return finish(pl, res), nil
}

// finish applies order, take and project to the in-memory rows.
func finish(pl *Plan, r *Result) *Result {
	numeric := func(s string) (float64, bool) { v, err := strconv.ParseFloat(s, 64); return v, err == nil }
	if len(pl.order) > 0 {
		keys := make([]sortKey, len(pl.order))
		for i, k := range pl.order {
			keys[i] = sortKey{canon(k.col), k.desc}
		}
		sort.SliceStable(r.Rows, func(i, j int) bool {
			for _, k := range keys {
				a, b := r.Rows[i][k.col], r.Rows[j][k.col]
				if a == b {
					continue
				}
				af, aok := numeric(a)
				bf, bok := numeric(b)
				var less bool
				if aok && bok {
					less = af < bf
				} else {
					less = a < b
				}
				if k.desc {
					return !less
				}
				return less
			}
			return false
		})
	}
	r.Total = len(r.Rows)
	if pl.hasTake && len(r.Rows) > pl.take {
		r.Rows = r.Rows[:pl.take]
	}
	if len(r.Rows) > MaxRows {
		r.Rows, r.Truncated = r.Rows[:MaxRows], true
	}
	if len(pl.project) > 0 && r.Mode == "aggregate" {
		r.Columns = pl.columns()
	}
	for _, row := range r.Rows {
		for _, c := range r.Columns {
			if _, ok := row[c]; !ok {
				row[c] = ""
			}
		}
	}
	return r
}
