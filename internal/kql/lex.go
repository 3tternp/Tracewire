package kql

import (
	"fmt"
	"strings"
	"unicode"
)

type tok struct {
	kind string // ident, str, num, op, eof
	val  string
	pos  int
}

func isIdentStart(r rune) bool { return unicode.IsLetter(r) || r == '_' }
func isIdentPart(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '.'
}

// splitPipes splits on '|' outside string literals.
func splitPipes(s string) ([]string, error) {
	var parts []string
	var cur strings.Builder
	var q rune
	esc := false
	for _, r := range s {
		switch {
		case q != 0:
			cur.WriteRune(r)
			if esc {
				esc = false
			} else if r == '\\' {
				esc = true
			} else if r == q {
				q = 0
			}
		case r == '"' || r == '\'':
			q = r
			cur.WriteRune(r)
		case r == '|':
			parts = append(parts, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	if q != 0 {
		return nil, fmt.Errorf("unterminated string literal")
	}
	parts = append(parts, cur.String())
	return parts, nil
}

func lex(s string) ([]tok, error) {
	var out []tok
	rs := []rune(s)
	for i := 0; i < len(rs); {
		r := rs[i]
		switch {
		case unicode.IsSpace(r):
			i++
		case r == '"' || r == '\'':
			q := r
			j := i + 1
			var b strings.Builder
			for ; j < len(rs) && rs[j] != q; j++ {
				if rs[j] == '\\' && j+1 < len(rs) {
					j++
					switch rs[j] {
					case 'n':
						b.WriteRune('\n')
					case 't':
						b.WriteRune('\t')
					default:
						b.WriteRune(rs[j])
					}
					continue
				}
				b.WriteRune(rs[j])
			}
			if j >= len(rs) {
				return nil, fmt.Errorf("unterminated string literal")
			}
			out = append(out, tok{"str", b.String(), i})
			i = j + 1
		case unicode.IsDigit(r):
			j := i
			for j < len(rs) && (unicode.IsDigit(rs[j]) || rs[j] == '.') {
				j++
			}
			// durations like 5m, 2h, 30s, 7d
			if j < len(rs) && strings.ContainsRune("smhd", rs[j]) && (j+1 >= len(rs) || !isIdentPart(rs[j+1])) {
				j++
			}
			out = append(out, tok{"num", string(rs[i:j]), i})
			i = j
		case isIdentStart(r):
			j := i
			for j < len(rs) && isIdentPart(rs[j]) {
				j++
			}
			word := string(rs[i:j])
			if strings.EqualFold(word, "in") && j < len(rs) && rs[j] == '~' {
				word, j = "in~", j+1
			}
			out = append(out, tok{"ident", word, i})
			i = j
		case r == '!' && i+1 < len(rs) && isIdentStart(rs[i+1]):
			j := i + 1
			for j < len(rs) && isIdentPart(rs[j]) {
				j++
			}
			out = append(out, tok{"ident", "!" + string(rs[i+1:j]), i})
			i = j
		default:
			two := ""
			if i+1 < len(rs) {
				two = string(rs[i : i+2])
			}
			switch two {
			case "==", "!=", "=~", "!~", "<=", ">=", "<>":
				out = append(out, tok{"op", two, i})
				i += 2
				continue
			}
			if strings.ContainsRune("()<>,=!*", r) {
				out = append(out, tok{"op", string(r), i})
				i++
				continue
			}
			return nil, fmt.Errorf("unexpected character %q at %d", r, i)
		}
	}
	return append(out, tok{"eof", "", len(rs)}), nil
}
