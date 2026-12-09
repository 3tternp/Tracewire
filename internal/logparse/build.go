package logparse

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// Token is one piece of a sample line shown in the visual builder.
type Token struct {
	Text    string `json:"text"`
	Type    string `json:"type"` // space time ip quoted bracket key number word punct
	Suggest string `json:"suggest,omitempty"`
}

var tokenRes = []struct {
	typ string
	re  *regexp.Regexp
}{
	{"space", regexp.MustCompile(`^\s+`)},
	{"quoted", regexp.MustCompile(`^(?:"[^"]*"|'[^']*')`)},
	{"bracket", regexp.MustCompile(`^\[[^\]]*\]`)},
	{"time", regexp.MustCompile(`^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?`)},
	{"time", regexp.MustCompile(`^[A-Z][a-z]{2}\s+\d{1,2}\s+(?:\d{4}\s+)?\d{2}:\d{2}:\d{2}`)},
	{"time", regexp.MustCompile(`^\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2}\s[+-]\d{4}`)},
	{"time", regexp.MustCompile(`^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}`)},
	{"time", regexp.MustCompile(`^\d{10}(?:\.\d+)?`)},
	{"time", regexp.MustCompile(`^\d{13}`)},
	{"ip", regexp.MustCompile(`^\d{1,3}(?:\.\d{1,3}){3}`)},
	{"key", regexp.MustCompile(`^[A-Za-z_][\w.\-]*=`)},
	{"number", regexp.MustCompile(`^-?\d+(?:\.\d+)?`)},
	{"word", regexp.MustCompile(`^[^\s=,;"'\[\]()<>|:]+`)},
}

const wordClass = `[^\s=,;"'\[\]()<>|:]`

// Tokenize splits a line into tokens, deterministically, so a selection can be
// described to the server by token index.
func Tokenize(line string) []Token {
	var out []Token
	rest := line
	for rest != "" {
		matched := false
		for _, tr := range tokenRes {
			loc := tr.re.FindStringIndex(rest)
			if loc == nil || loc[1] == 0 {
				continue
			}
			text := rest[:loc[1]]
			typ := tr.typ
			// A "number" or "time" glued to letters is really part of a word (e.g. 4120abc).
			if (typ == "number" || typ == "time" || typ == "ip") && len(rest) > loc[1] {
				if r := rune(rest[loc[1]]); unicode.IsLetter(r) || r == '_' {
					continue
				}
			}
			out = append(out, Token{Text: text, Type: typ})
			rest = rest[loc[1]:]
			matched = true
			break
		}
		if !matched {
			r := []rune(rest)[0]
			out = append(out, Token{Text: string(r), Type: "punct"})
			rest = rest[len(string(r)):]
		}
	}
	// Name the value that follows "key=" after the key, and a time token "time".
	for i, t := range out {
		if t.Type == "key" && i+1 < len(out) && out[i+1].Type != "space" && out[i+1].Type != "key" {
			out[i+1].Suggest = strings.ToLower(strings.TrimSuffix(t.Text, "="))
		}
	}
	for i := range out {
		if out[i].Type == "time" && out[i].Suggest == "" {
			out[i].Suggest = "time"
			break
		}
	}
	return out
}

// Selection marks tokens From..To (inclusive) as a named field.
type Selection struct {
	From int    `json:"from"`
	To   int    `json:"to"`
	Name string `json:"name"`
	Type string `json:"type,omitempty"` // optional override: text, rest, word, number, ip, time
}

var nameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,40}$`)

// Build turns a sample line and the fields the user marked into a regex. Parts of
// the line that were not marked are generalised by token type (numbers, IPs,
// timestamps and brackets match any value; plain words stay literal unless loose).
func Build(line string, sels []Selection, loose bool) (string, error) {
	toks := Tokenize(line)
	if len(toks) == 0 {
		return "", fmt.Errorf("empty sample line")
	}
	if len(sels) == 0 {
		return "", fmt.Errorf("select at least one field")
	}
	sort.Slice(sels, func(i, j int) bool { return sels[i].From < sels[j].From })
	seen := map[string]bool{}
	byStart := map[int]Selection{}
	end := -1
	for _, s := range sels {
		switch {
		case !nameRe.MatchString(s.Name):
			return "", fmt.Errorf("field name %q must start with a letter and use only letters, digits and _", s.Name)
		case seen[s.Name]:
			return "", fmt.Errorf("field name %q is used twice", s.Name)
		case s.From < 0 || s.To < s.From || s.To >= len(toks):
			return "", fmt.Errorf("selection for %q is outside the line", s.Name)
		case s.From <= end:
			return "", fmt.Errorf("selection for %q overlaps another field", s.Name)
		case toks[s.From].Type == "space" || toks[s.To].Type == "space":
			return "", fmt.Errorf("selection for %q starts or ends on a space", s.Name)
		}
		seen[s.Name] = true
		byStart[s.From] = s
		end = s.To
	}
	last := end // pieces after the last selected token collapse into .*
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i <= last; i++ {
		if s, ok := byStart[i]; ok {
			b.WriteString(selPattern(toks, s, i == len(toks)-1 || s.To == len(toks)-1))
			i = s.To
			continue
		}
		b.WriteString(generalize(toks[i], loose))
	}
	if last < len(toks)-1 {
		b.WriteString(`.*`)
	}
	return b.String(), nil
}

func selPattern(toks []Token, s Selection, atEnd bool) string {
	n := s.Name
	typ := s.Type
	if typ == "" {
		if s.From == s.To {
			typ = toks[s.From].Type
		} else {
			typ = "text"
		}
	}
	switch {
	case typ == "rest" || (typ == "text" && atEnd && s.To == len(toks)-1):
		return `(?P<` + n + `>.*)`
	case typ == "text":
		return `(?P<` + n + `>.+?)`
	case typ == "ip":
		return `(?P<` + n + `>\d{1,3}(?:\.\d{1,3}){3})`
	case typ == "number":
		return `(?P<` + n + `>-?\d+(?:\.\d+)?)`
	case typ == "time":
		return `(?P<` + n + `>` + timePattern(toks[s.From].Text) + `)`
	case typ == "quoted":
		q := toks[s.From].Text[:1]
		return regexp.QuoteMeta(q) + `(?P<` + n + `>[^` + q + `]*)` + regexp.QuoteMeta(q)
	case typ == "bracket":
		return `\[(?P<` + n + `>[^\]]*)\]`
	}
	return `(?P<` + n + `>` + wordClass + `+)`
}

func generalize(t Token, loose bool) string {
	switch t.Type {
	case "space":
		return `\s+`
	case "time":
		return timePattern(t.Text)
	case "ip":
		return `\d{1,3}(?:\.\d{1,3}){3}`
	case "number":
		return `-?\d+(?:\.\d+)?`
	case "quoted":
		q := t.Text[:1]
		return regexp.QuoteMeta(q) + `[^` + q + `]*` + regexp.QuoteMeta(q)
	case "bracket":
		return `\[[^\]]*\]`
	case "word":
		if loose || strings.IndexFunc(t.Text, unicode.IsDigit) >= 0 {
			return wordClass + `+`
		}
	}
	return regexp.QuoteMeta(t.Text)
}

// timePattern generalises a timestamp: digit runs keep their width for years and
// epochs, letters match any month/day name, separators stay literal.
func timePattern(s string) string {
	var b strings.Builder
	rs := []rune(s)
	afterFrac := false
	for i := 0; i < len(rs); {
		r := rs[i]
		switch {
		case unicode.IsDigit(r):
			j := i
			for j < len(rs) && unicode.IsDigit(rs[j]) {
				j++
			}
			n := j - i
			switch {
			case afterFrac:
				b.WriteString(`\d+`)
			case n == 4 || n >= 9:
				fmt.Fprintf(&b, `\d{%d}`, n)
			default:
				b.WriteString(`\d{1,2}`)
			}
			afterFrac = false
			i = j
		case unicode.IsLetter(r):
			j := i
			for j < len(rs) && unicode.IsLetter(rs[j]) {
				j++
			}
			if j-i == 1 && (r == 'T' || r == 'Z') {
				b.WriteRune(r)
			} else {
				b.WriteString(`[A-Za-z]+`)
			}
			i = j
		case unicode.IsSpace(r):
			for i < len(rs) && unicode.IsSpace(rs[i]) {
				i++
			}
			b.WriteString(`\s+`)
		default:
			afterFrac = r == '.' || r == ','
			b.WriteString(regexp.QuoteMeta(string(r)))
			i++
		}
	}
	return b.String()
}
