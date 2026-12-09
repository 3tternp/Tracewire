// Package logparse is Tracewire's parser engine: regex and key=value parsers that
// turn one log line into an event, a registry that can be swapped while the
// service runs, and the helpers behind the visual (no-code) parser builder.
//
// Patterns use Go's RE2 engine, so a user-supplied pattern cannot cause
// catastrophic backtracking.
package logparse

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/3tternp/tracewire/internal/store"
)

// Parser describes how to read one log format.
type Parser struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Source     string   `json:"source,omitempty"`      // Event.Source; defaults to the ID
	Kind       string   `json:"kind,omitempty"`        // "regex" (default) or "kv"
	Pattern    string   `json:"pattern,omitempty"`     // regex with named groups
	TimeFormat string   `json:"time_format,omitempty"` // "", "auto", a Go layout, "unix", "unix_ms", "unix_us"
	KVFrom     string   `json:"kv_from,omitempty"`     // also read key=value pairs out of this group
	Require    []string `json:"require,omitempty"`     // kv: at least one of these keys must be present
	MinPairs   int      `json:"min_pairs,omitempty"`   // kv: minimum number of pairs (default 3)
	Builtin    bool     `json:"builtin,omitempty"`

	// Builder state, kept so the visual builder can reopen a saved parser.
	Sample     string      `json:"sample,omitempty"`
	Selections []Selection `json:"selections,omitempty"`
	Loose      bool        `json:"loose,omitempty"`

	re *regexp.Regexp
}

var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_\-]{0,47}$`)

// Compile validates the parser and prepares it for matching.
func (p *Parser) Compile() error {
	if !idRe.MatchString(p.ID) {
		return fmt.Errorf("parser id must be 1-48 characters of a-z 0-9 _ -")
	}
	if p.Kind == "" {
		p.Kind = "regex"
	}
	switch p.Kind {
	case "kv":
		if p.MinPairs <= 0 {
			p.MinPairs = 3
		}
		return nil
	case "regex":
	default:
		return fmt.Errorf("unknown parser kind %q", p.Kind)
	}
	if len(p.Pattern) == 0 || len(p.Pattern) > 4096 {
		return fmt.Errorf("pattern must be 1-4096 characters")
	}
	re, err := regexp.Compile(p.Pattern)
	if err != nil {
		return fmt.Errorf("bad pattern: %v", err)
	}
	named := 0
	for _, n := range re.SubexpNames() {
		if n != "" {
			named++
		}
	}
	if named == 0 {
		return fmt.Errorf("pattern needs at least one named group, e.g. (?P<msg>.*)")
	}
	if p.TimeFormat != "" && p.TimeFormat != "auto" && !strings.HasPrefix(p.TimeFormat, "unix") {
		ref := time.Date(2031, 7, 23, 14, 36, 48, 0, time.UTC)
		s := ref.Format(p.TimeFormat)
		if !strings.Contains(s, "36") && !strings.Contains(s, "48") {
			return fmt.Errorf("time format %q must include minutes or seconds (use Go layout such as 2006-01-02 15:04:05)", p.TimeFormat)
		}
		if _, err := time.Parse(p.TimeFormat, s); err != nil {
			return fmt.Errorf("bad time format %q: %v", p.TimeFormat, err)
		}
	}
	p.re = re
	return nil
}

// Parse reads one line. ok is false when the line is not this format.
func (p *Parser) Parse(line string, now time.Time) (store.Event, bool) {
	line = strings.TrimRight(line, "\r\n")
	if p.Kind == "kv" {
		return p.parseKV(line, now)
	}
	if p.re == nil {
		return store.Event{}, false
	}
	m := p.re.FindStringSubmatch(line)
	if m == nil {
		return store.Event{}, false
	}
	ev := store.Event{Source: orStr(p.Source, p.ID), Msg: line, Fields: map[string]string{"parser": p.ID}}
	for i, name := range p.re.SubexpNames() {
		if name == "" || i >= len(m) {
			continue
		}
		setField(&ev, name, m[i], p.TimeFormat, now)
	}
	if p.KVFrom != "" {
		if i := p.re.SubexpIndex(p.KVFrom); i > 0 {
			for k, v := range kvPairs(m[i]) {
				if _, taken := ev.Fields[k]; !taken {
					ev.Fields[k] = v
				}
			}
		}
	}
	return ev, true
}

func (p *Parser) parseKV(line string, now time.Time) (store.Event, bool) {
	kv := kvPairs(line)
	if len(kv) < p.MinPairs {
		return store.Event{}, false
	}
	if len(p.Require) > 0 {
		ok := false
		for _, k := range p.Require {
			if _, has := kv[k]; has {
				ok = true
			}
		}
		if !ok {
			return store.Event{}, false
		}
	}
	ev := store.Event{Source: orStr(p.Source, p.ID), Msg: line, Fields: map[string]string{"parser": p.ID}}
	if d, t := kv["date"], kv["time"]; d != "" && t != "" {
		kv["time"] = d + " " + t
		delete(kv, "date")
	}
	for k, v := range kv {
		setField(&ev, kvAlias(k), v, p.TimeFormat, now)
	}
	return ev, true
}

// kvAlias maps the keys firewalls commonly use onto Tracewire's field names.
func kvAlias(k string) string {
	switch k {
	case "srcip", "src", "sourceip", "src_ip_addr":
		return "src_ip"
	case "dstip", "dst", "destip", "dest_ip", "destinationip":
		return "dest_ip"
	case "srcport", "spt", "sport":
		return "src_port"
	case "dstport", "dpt", "dport":
		return "dest_port"
	case "devname", "hostname", "dvc", "device":
		return "host"
	case "severity", "pri", "loglevel":
		return "level"
	case "message", "logdesc":
		return "msg"
	case "timestamp", "eventtime":
		return "time"
	}
	return k
}

var reKV = regexp.MustCompile(`([A-Za-z_][\w.\-]*)=("(?:[^"\\]|\\.)*"|'[^']*'|[^\s"',;]*)`)

// kvPairs extracts key=value pairs (values may be quoted). Keys are lower-cased.
func kvPairs(s string) map[string]string {
	out := map[string]string{}
	for _, m := range reKV.FindAllStringSubmatch(s, 64) {
		v := m[2]
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		k := strings.ToLower(m[1])
		if _, dup := out[k]; !dup && v != "" {
			out[k] = v
		}
	}
	return out
}

func setField(ev *store.Event, name, val, tfmt string, now time.Time) {
	val = strings.TrimSpace(val)
	if val == "" {
		return
	}
	switch name {
	case "time":
		if t, ok := ParseTime(val, tfmt, now); ok {
			ev.Time = t
		} else {
			ev.Fields["time_raw"] = val
		}
	case "host":
		ev.Host = val
	case "level":
		ev.Level = NormLevel(val)
	case "msg":
		ev.Msg = val
	case "source":
		ev.Source = val
	default:
		ev.Fields[name] = val
	}
}

// NormLevel maps the many spellings of severity onto Tracewire's levels.
func NormLevel(s string) string {
	l := strings.ToLower(strings.TrimSpace(s))
	if n, err := strconv.Atoi(l); err == nil && n >= 0 && n <= 7 {
		return []string{"crit", "crit", "crit", "error", "warning", "info", "info", "debug"}[n]
	}
	switch l {
	case "warn":
		return "warning"
	case "err":
		return "error"
	case "critical", "fatal", "panic", "emerg", "emergency", "alert":
		return "crit"
	case "information", "informational", "notice", "note", "system", "log", "statement", "detail", "hint":
		return "info"
	case "trace":
		return "debug"
	}
	return l
}

var autoLayouts = []string{
	"2006-01-02T15:04:05Z07:00", "2006-01-02T15:04:05", "2006-01-02 15:04:05Z07:00", "2006-01-02 15:04:05 -0700",
	"2006-01-02 15:04:05 MST", "2006-01-02 15:04:05", "2006/01/02 15:04:05", "02/Jan/2006:15:04:05 -0700",
	"Jan _2 2006 15:04:05", "Jan _2 15:04:05", "Mon Jan _2 15:04:05 2006", "Mon, 02 Jan 2006 15:04:05 -0700",
	"01/02/2006 15:04:05", "02-Jan-2006 15:04:05",
}

// ParseTime reads a timestamp in the given format ("" or "auto" tries common ones).
func ParseTime(s, format string, now time.Time) (time.Time, bool) {
	s = strings.TrimSpace(strings.ReplaceAll(s, ",", "."))
	switch {
	case strings.HasPrefix(format, "unix"):
		return parseEpoch(s)
	case format != "" && format != "auto":
		if t, err := time.Parse(format, s); err == nil {
			return fixYear(t, now).UTC(), true
		}
	}
	if t, ok := parseEpoch(s); ok {
		return t, true
	}
	for _, l := range autoLayouts {
		if t, err := time.Parse(l, s); err == nil {
			return fixYear(t, now).UTC(), true
		}
	}
	return time.Time{}, false
}

func fixYear(t, now time.Time) time.Time {
	if t.Year() == 0 { // layouts such as syslog's omit the year
		y := now.Year()
		t = time.Date(y, t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), t.Location())
		if t.After(now.Add(48 * time.Hour)) { // December line read in January
			t = t.AddDate(-1, 0, 0)
		}
	}
	return t
}

var reEpoch = regexp.MustCompile(`^\d{9,17}(?:\.\d+)?$`)

func parseEpoch(s string) (time.Time, bool) {
	if !reEpoch.MatchString(s) {
		return time.Time{}, false
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return time.Time{}, false
	}
	switch intLen(s) {
	case 13:
		return time.UnixMilli(int64(f)).UTC(), true
	case 16, 17:
		return time.UnixMicro(int64(f)).UTC(), true
	}
	sec := int64(f)
	return time.Unix(sec, int64((f-float64(sec))*1e9)).UTC(), true
}

func intLen(s string) int {
	if i := strings.IndexByte(s, '.'); i >= 0 {
		return i
	}
	return len(s)
}

// GuessTimeFormat names the layout that reads s: a Go layout, "unix" or "unix_ms".
func GuessTimeFormat(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, ",", "."))
	if reEpoch.MatchString(s) {
		switch intLen(s) {
		case 13:
			return "unix_ms"
		case 16, 17:
			return "unix_us"
		}
		return "unix"
	}
	for _, l := range autoLayouts {
		if _, err := time.Parse(l, s); err == nil {
			return l
		}
	}
	return "auto"
}

func orStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
