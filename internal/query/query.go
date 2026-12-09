// Package query implements Tracewire's tiny hunt language:
//
//	host=web-1 AND level!=info AND msg~"failed login" OR source=auth
//
// Operators: = != ~ (substring, case-insensitive) !~ . AND binds tighter than OR.
// A bare word matches as a substring of msg.
package query

import (
	"fmt"
	"strings"

	"github.com/3tternp/tracewire/internal/store"
)

type cond struct {
	field, op, val string
}

// Query is a parsed expression: OR of AND-groups.
type Query struct{ groups [][]cond }

func tokenize(s string) ([]string, error) {
	var toks []string
	var cur strings.Builder
	inQ := false
	flush := func() {
		if cur.Len() > 0 {
			toks = append(toks, cur.String())
			cur.Reset()
		}
	}
	for _, r := range s {
		switch {
		case r == '"':
			inQ = !inQ
			cur.WriteRune(r)
		case r == ' ' && !inQ:
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	if inQ {
		return nil, fmt.Errorf("unterminated quote")
	}
	flush()
	return toks, nil
}

func parseCond(t string) (cond, error) {
	for _, op := range []string{"!=", "!~", "=", "~"} {
		if i := strings.Index(t, op); i > 0 {
			return cond{t[:i], op, strings.Trim(t[i+len(op):], `"`)}, nil
		}
	}
	if t == "" {
		return cond{}, fmt.Errorf("empty term")
	}
	return cond{"msg", "~", strings.Trim(t, `"`)}, nil
}

// Parse compiles a query string. The empty string matches everything.
func Parse(s string) (*Query, error) {
	toks, err := tokenize(s)
	if err != nil {
		return nil, err
	}
	q := &Query{}
	if len(toks) == 0 {
		return q, nil
	}
	var group []cond
	expectTerm := true
	for _, t := range toks {
		up := strings.ToUpper(t)
		if !expectTerm && (up == "AND" || up == "OR") {
			if up == "OR" {
				q.groups = append(q.groups, group)
				group = nil
			}
			expectTerm = true
			continue
		}
		if !expectTerm {
			return nil, fmt.Errorf("expected AND/OR before %q", t)
		}
		c, err := parseCond(t)
		if err != nil {
			return nil, err
		}
		group = append(group, c)
		expectTerm = false
	}
	if expectTerm {
		return nil, fmt.Errorf("dangling operator")
	}
	q.groups = append(q.groups, group)
	return q, nil
}

func (c cond) match(e *store.Event) bool {
	v := e.Get(c.field)
	switch c.op {
	case "=":
		return v == c.val
	case "!=":
		return v != c.val
	case "~":
		return strings.Contains(strings.ToLower(v), strings.ToLower(c.val))
	case "!~":
		return !strings.Contains(strings.ToLower(v), strings.ToLower(c.val))
	}
	return false
}

// SQL renders the query as a ClickHouse boolean expression with bound parameters.
// Semantics mirror Match: "=" exact, "~" case-insensitive substring; a missing map key
// reads as the empty string, so "!=" matches events that lack the field.
func (q *Query) SQL(b *store.SQLBuilder) string {
	if len(q.groups) == 0 {
		return "1"
	}
	ors := make([]string, 0, len(q.groups))
	for _, g := range q.groups {
		ands := make([]string, 0, len(g))
		for _, c := range g {
			col := b.Col(c.field)
			v := b.Param(c.val)
			switch c.op {
			case "=":
				ands = append(ands, col+" = "+v)
			case "!=":
				ands = append(ands, col+" != "+v)
			case "~":
				ands = append(ands, "positionCaseInsensitiveUTF8("+col+", "+v+") > 0")
			case "!~":
				ands = append(ands, "positionCaseInsensitiveUTF8("+col+", "+v+") = 0")
			}
		}
		ors = append(ors, "("+strings.Join(ands, " AND ")+")")
	}
	return strings.Join(ors, " OR ")
}

// Match reports whether e satisfies the query.
func (q *Query) Match(e *store.Event) bool {
	if len(q.groups) == 0 {
		return true
	}
	for _, g := range q.groups {
		ok := true
		for _, c := range g {
			if !c.match(e) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}
