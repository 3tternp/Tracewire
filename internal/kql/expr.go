package kql

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/3tternp/tracewire/internal/store"
)

// Aliases let queries written against other schemas (K3, Sentinel-style) work unchanged.
var aliases = map[string]string{
	"timestamp": "time", "time": "time", "timegenerated": "time", "_time": "time",
	"computer": "host", "hostname": "host", "host": "host",
	"message": "msg", "msg": "msg",
	"severity": "level", "level": "level",
	"source": "source", "provider": "source",
}

func canon(f string) string {
	if a, ok := aliases[strings.ToLower(f)]; ok {
		return a
	}
	return f
}

// col is a SQL expression for a canonical field.
func col(b *store.SQLBuilder, f string) string {
	if f == "time" {
		return "time"
	}
	return b.Col(f)
}

func value(e *store.Event, f string) string { return e.Get(f) }

type expr interface {
	match(*store.Event) bool
	sql(*store.SQLBuilder) string
}

type andExpr struct{ l, r expr }
type orExpr struct{ l, r expr }
type notExpr struct{ x expr }

func (a andExpr) match(e *store.Event) bool { return a.l.match(e) && a.r.match(e) }
func (a andExpr) sql(b *store.SQLBuilder) string {
	return "(" + a.l.sql(b) + " AND " + a.r.sql(b) + ")"
}
func (o orExpr) match(e *store.Event) bool { return o.l.match(e) || o.r.match(e) }
func (o orExpr) sql(b *store.SQLBuilder) string {
	return "(" + o.l.sql(b) + " OR " + o.r.sql(b) + ")"
}
func (n notExpr) match(e *store.Event) bool      { return !n.x.match(e) }
func (n notExpr) sql(b *store.SQLBuilder) string { return "NOT (" + n.x.sql(b) + ")" }

// tokenPattern is the RE2 pattern for `has`: the term as a whole token,
// case-insensitive, bounded by start/end or any non-letter/digit rune.
// The same pattern runs in ClickHouse (match) and in memory (regexp).
func tokenPattern(v string) string {
	return `(?i)(?:^|[^\p{L}\p{N}])` + regexp.QuoteMeta(v) + `(?:$|[^\p{L}\p{N}])`
}

var tokenCache sync.Map

func tokenRE(v string) *regexp.Regexp {
	if r, ok := tokenCache.Load(v); ok {
		return r.(*regexp.Regexp)
	}
	r := regexp.MustCompile(tokenPattern(v))
	tokenCache.Store(v, r)
	return r
}

// cmp is "field op value(s)".
type cmp struct {
	field string
	op    string
	vals  []string
	re    *regexp.Regexp
	num   float64
	t     time.Time
}

func (c *cmp) match(e *store.Event) bool {
	if c.field == "time" {
		switch c.op {
		case ">":
			return e.Time.After(c.t)
		case ">=":
			return !e.Time.Before(c.t)
		case "<":
			return e.Time.Before(c.t)
		case "<=":
			return !e.Time.After(c.t)
		case "==":
			return e.Time.Equal(c.t)
		case "!=":
			return !e.Time.Equal(c.t)
		}
		return false
	}
	v := value(e, c.field)
	lv := strings.ToLower(v)
	any := func(f func(string) bool) bool {
		for _, x := range c.vals {
			if f(x) {
				return true
			}
		}
		return false
	}
	switch c.op {
	case "==":
		return v == c.vals[0]
	case "!=":
		return v != c.vals[0]
	case "=~":
		return strings.EqualFold(v, c.vals[0])
	case "!~":
		return !strings.EqualFold(v, c.vals[0])
	case "contains":
		return strings.Contains(lv, strings.ToLower(c.vals[0]))
	case "!contains":
		return !strings.Contains(lv, strings.ToLower(c.vals[0]))
	case "has":
		return tokenRE(c.vals[0]).MatchString(v)
	case "!has":
		return !tokenRE(c.vals[0]).MatchString(v)
	case "startswith":
		return strings.HasPrefix(lv, strings.ToLower(c.vals[0]))
	case "endswith":
		return strings.HasSuffix(lv, strings.ToLower(c.vals[0]))
	case "in":
		return any(func(x string) bool { return v == x })
	case "!in":
		return !any(func(x string) bool { return v == x })
	case "in~":
		return any(func(x string) bool { return strings.EqualFold(v, x) })
	case "has_any":
		return any(func(x string) bool { return tokenRE(x).MatchString(v) })
	case "matches":
		return c.re.MatchString(v)
	case ">", ">=", "<", "<=":
		x, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return false
		}
		switch c.op {
		case ">":
			return x > c.num
		case ">=":
			return x >= c.num
		case "<":
			return x < c.num
		}
		return x <= c.num
	}
	return false
}

func (c *cmp) sql(b *store.SQLBuilder) string {
	if c.field == "time" {
		op := c.op
		if op == "==" {
			op = "="
		}
		return "time " + op + " parseDateTime64BestEffort(" + b.Param(c.t.UTC().Format("2006-01-02 15:04:05.000")) + ", 3, 'UTC')"
	}
	x := col(b, c.field)
	p := func(i int) string { return b.Param(c.vals[i]) }
	list := func(fold bool) string {
		ps := make([]string, len(c.vals))
		for i := range c.vals {
			ps[i] = p(i)
			if fold {
				ps[i] = "lowerUTF8(" + ps[i] + ")"
			}
		}
		return strings.Join(ps, ", ")
	}
	switch c.op {
	case "==":
		return x + " = " + p(0)
	case "!=":
		return x + " != " + p(0)
	case "=~":
		return "lowerUTF8(" + x + ") = lowerUTF8(" + p(0) + ")"
	case "!~":
		return "lowerUTF8(" + x + ") != lowerUTF8(" + p(0) + ")"
	case "contains":
		return "positionCaseInsensitiveUTF8(" + x + ", " + p(0) + ") > 0"
	case "!contains":
		return "positionCaseInsensitiveUTF8(" + x + ", " + p(0) + ") = 0"
	case "has":
		return "match(" + x + ", " + b.Param(tokenPattern(c.vals[0])) + ")"
	case "!has":
		return "NOT match(" + x + ", " + b.Param(tokenPattern(c.vals[0])) + ")"
	case "startswith":
		return "startsWith(lowerUTF8(" + x + "), lowerUTF8(" + p(0) + "))"
	case "endswith":
		return "endsWith(lowerUTF8(" + x + "), lowerUTF8(" + p(0) + "))"
	case "in":
		return x + " IN (" + list(false) + ")"
	case "!in":
		return x + " NOT IN (" + list(false) + ")"
	case "in~":
		return "lowerUTF8(" + x + ") IN (" + list(true) + ")"
	case "has_any":
		parts := make([]string, len(c.vals))
		for i := range c.vals {
			parts[i] = "match(" + x + ", " + b.Param(tokenPattern(c.vals[i])) + ")"
		}
		return "(" + strings.Join(parts, " OR ") + ")"
	case "matches":
		return "match(" + x + ", " + p(0) + ")"
	case ">", ">=", "<", "<=":
		return "toFloat64OrNull(" + x + ") " + c.op + " " + strconv.FormatFloat(c.num, 'g', -1, 64)
	}
	return "0"
}

// ---- parser ----

type parser struct {
	toks []tok
	i    int
	now  time.Time
}

func (p *parser) peek() tok { return p.toks[p.i] }
func (p *parser) next() tok { t := p.toks[p.i]; p.i++; return t }
func (p *parser) isWord(w string) bool {
	t := p.peek()
	return t.kind == "ident" && strings.EqualFold(t.val, w)
}
func (p *parser) eatOp(o string) bool {
	if t := p.peek(); t.kind == "op" && t.val == o {
		p.i++
		return true
	}
	return false
}

func (p *parser) parseOr() (expr, error) {
	l, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.isWord("or") {
		p.next()
		r, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		l = orExpr{l, r}
	}
	return l, nil
}

func (p *parser) parseAnd() (expr, error) {
	l, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	for p.isWord("and") {
		p.next()
		r, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		l = andExpr{l, r}
	}
	return l, nil
}

func (p *parser) parseNot() (expr, error) {
	if p.isWord("not") || p.peek().kind == "op" && p.peek().val == "!" {
		p.next()
		x, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return notExpr{x}, nil
	}
	if p.eatOp("(") {
		x, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if !p.eatOp(")") {
			return nil, fmt.Errorf("missing )")
		}
		return x, nil
	}
	return p.parseCmp()
}

var wordOps = map[string]string{
	"contains": "contains", "!contains": "!contains", "has": "has", "!has": "!has",
	"startswith": "startswith", "endswith": "endswith", "in": "in", "!in": "!in", "in~": "in~",
	"has_any": "has_any", "matches": "matches",
}

func (p *parser) parseCmp() (expr, error) {
	ft := p.next()
	if ft.kind != "ident" {
		return nil, fmt.Errorf("expected a field name at position %d", ft.pos)
	}
	c := &cmp{field: canon(ft.val)}
	ot := p.next()
	switch {
	case ot.kind == "op":
		switch ot.val {
		case "==", "!=", "=~", "!~", ">", ">=", "<", "<=":
			c.op = ot.val
		case "=":
			c.op = "=="
		case "<>":
			c.op = "!="
		default:
			return nil, fmt.Errorf("unexpected operator %q", ot.val)
		}
	case ot.kind == "ident":
		lw := strings.ToLower(ot.val)
		if lw == "matches" { // "matches regex"
			if !p.isWord("regex") {
				return nil, fmt.Errorf(`expected "regex" after matches`)
			}
			p.next()
		}
		op, ok := wordOps[lw]
		if !ok {
			return nil, fmt.Errorf("unknown operator %q", ot.val)
		}
		c.op = op
	default:
		return nil, fmt.Errorf("expected an operator after %q", ft.val)
	}
	if c.field == "time" {
		switch c.op {
		case "==", "!=", ">", ">=", "<", "<=":
		default:
			return nil, fmt.Errorf("time supports only comparison operators")
		}
		t, err := p.parseTime()
		if err != nil {
			return nil, err
		}
		c.t = t
		return c, nil
	}
	switch c.op {
	case "in", "!in", "in~", "has_any":
		if !p.eatOp("(") {
			return nil, fmt.Errorf("%s needs a (list)", c.op)
		}
		for {
			v, err := p.parseLiteral()
			if err != nil {
				return nil, err
			}
			c.vals = append(c.vals, v)
			if p.eatOp(",") {
				continue
			}
			break
		}
		if !p.eatOp(")") {
			return nil, fmt.Errorf("missing ) after list")
		}
	default:
		v, err := p.parseLiteral()
		if err != nil {
			return nil, err
		}
		c.vals = []string{v}
		switch c.op {
		case ">", ">=", "<", "<=":
			n, err := strconv.ParseFloat(v, 64)
			if err != nil {
				return nil, fmt.Errorf("%s needs a number, got %q", c.op, v)
			}
			c.num = n
		case "matches":
			re, err := regexp.Compile(v)
			if err != nil {
				return nil, fmt.Errorf("bad regex: %v", err)
			}
			c.re = re
		}
	}
	return c, nil
}

func (p *parser) parseLiteral() (string, error) {
	t := p.next()
	switch t.kind {
	case "str":
		return t.val, nil
	case "num":
		return t.val, nil
	case "ident": // bare word: true, false, or unquoted token
		return t.val, nil
	}
	return "", fmt.Errorf("expected a value at position %d", t.pos)
}

// parseDuration reads 30s, 5m, 2h, 7d.
func parseDuration(s string) (time.Duration, error) {
	if len(s) < 2 {
		return 0, fmt.Errorf("bad duration %q", s)
	}
	n, err := strconv.ParseFloat(s[:len(s)-1], 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("bad duration %q", s)
	}
	unit := map[byte]time.Duration{'s': time.Second, 'm': time.Minute, 'h': time.Hour, 'd': 24 * time.Hour}[s[len(s)-1]]
	if unit == 0 {
		return 0, fmt.Errorf("bad duration %q (use s, m, h or d)", s)
	}
	return time.Duration(n * float64(unit)), nil
}

func (p *parser) parseTime() (time.Time, error) {
	t := p.next()
	if t.kind == "str" || t.kind == "num" && !strings.ContainsAny(t.val[len(t.val)-1:], "smhd") {
		return parseTimeLit(t.val)
	}
	if t.kind != "ident" {
		return time.Time{}, fmt.Errorf("expected ago(5m), datetime(\"...\") or now()")
	}
	switch strings.ToLower(t.val) {
	case "now":
		if !p.eatOp("(") || !p.eatOp(")") {
			return time.Time{}, fmt.Errorf("now() takes no arguments")
		}
		return p.now, nil
	case "ago", "datetime_ago", "datetime", "todatetime":
		if !p.eatOp("(") {
			return time.Time{}, fmt.Errorf("%s needs (...)", t.val)
		}
		a := p.next()
		if !p.eatOp(")") {
			return time.Time{}, fmt.Errorf("missing ) after %s(", t.val)
		}
		if lw := strings.ToLower(t.val); lw == "datetime" || lw == "todatetime" {
			return parseTimeLit(a.val)
		}
		d, err := parseDuration(a.val)
		if err != nil {
			return time.Time{}, err
		}
		return p.now.Add(-d), nil
	}
	return time.Time{}, fmt.Errorf("unknown time function %q", t.val)
}

func parseTimeLit(s string) (time.Time, error) {
	for _, l := range []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02"} {
		if t, err := time.ParseInLocation(l, s, time.UTC); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("bad datetime %q (use RFC 3339, e.g. 2026-03-01T10:00:00Z)", s)
}

// Query adapts an expression to store.Query.
type Query struct{ x expr }

func (q Query) Match(e *store.Event) bool      { return q.x.match(e) }
func (q Query) SQL(b *store.SQLBuilder) string { return q.x.sql(b) }
