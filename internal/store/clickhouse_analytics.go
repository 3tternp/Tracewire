package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

func (s *ClickHouse) Aggregate(ctx context.Context, f Filter, a AggSpec) ([]AggRow, error) {
	b := NewSQLBuilder()
	where := whereOf(f, b)
	var sel, group []string
	nk := 0
	if a.BinSec > 0 {
		sel = append(sel, fmt.Sprintf("formatDateTime(toStartOfInterval(time, INTERVAL %d SECOND), '%%Y-%%m-%%dT%%H:%%i:%%SZ', 'UTC') AS k%d", a.BinSec, nk))
		group = append(group, fmt.Sprintf("k%d", nk))
		nk++
	}
	for _, by := range a.By {
		sel = append(sel, fmt.Sprintf("toString(%s) AS k%d", b.Col(by), nk))
		group = append(group, fmt.Sprintf("k%d", nk))
		nk++
	}
	var val string
	switch a.Fn {
	case "dcount":
		val = "uniqExact(" + b.Col(a.Field) + ")"
	case "sum", "avg", "min", "max":
		val = a.Fn + "(toFloat64OrNull(" + b.Col(a.Field) + "))"
	default:
		val = "count()"
	}
	sel = append(sel, "toFloat64("+val+") AS v")
	q := "SELECT " + strings.Join(sel, ", ") + " FROM events WHERE " + strings.Join(where, " AND ")
	if len(group) > 0 {
		q += " GROUP BY " + strings.Join(group, ", ")
	}
	if len(group) > 0 {
		dir := "ASC"
		if a.Desc {
			dir = "DESC"
		}
		var ord []string
		switch {
		case a.OrderBy == "value":
			ord = append(ord, "v "+dir)
		case a.OrderBy == "key" && a.KeyIdx >= 0 && a.KeyIdx < len(group):
			k := group[a.KeyIdx]
			ord = append(ord, "toFloat64OrNull("+k+") "+dir+" NULLS LAST", k+" "+dir)
		case a.OrderBy == "" && a.BinSec > 0:
			ord = append(ord, "k0 ASC")
		}
		ord = append(ord, "v DESC")
		ord = append(ord, group...)
		q += " ORDER BY " + strings.Join(ord, ", ")
	}
	q += fmt.Sprintf(" LIMIT %d", a.limit())
	rows := []AggRow{}
	err := s.c.Query(ctx, q, b.Params, func(raw json.RawMessage) error {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			return err
		}
		r := AggRow{Keys: make([]string, nk)}
		for i := 0; i < nk; i++ {
			if err := json.Unmarshal(m[fmt.Sprintf("k%d", i)], &r.Keys[i]); err != nil {
				return err
			}
		}
		if string(m["v"]) != "null" {
			if err := json.Unmarshal(m["v"], &r.Value); err != nil {
				return err
			}
		}
		rows = append(rows, r)
		return nil
	})
	return rows, err
}

func (s *ClickHouse) FieldNames(ctx context.Context, f Filter, limit int) ([]FieldCount, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	b := NewSQLBuilder()
	q := "SELECT arrayJoin(mapKeys(fields)) AS k, toFloat64(count()) AS n FROM events WHERE " + strings.Join(whereOf(f, b), " AND ") +
		fmt.Sprintf(" GROUP BY k ORDER BY n DESC, k LIMIT %d", limit)
	out := []FieldCount{}
	err := s.c.Query(ctx, q, b.Params, func(raw json.RawMessage) error {
		var r struct {
			K string  `json:"k"`
			N float64 `json:"n"`
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			return err
		}
		out = append(out, FieldCount{r.K, int64(r.N)})
		return nil
	})
	return out, err
}
