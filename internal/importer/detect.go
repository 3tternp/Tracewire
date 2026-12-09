package importer

import (
	"bytes"
	"encoding/csv"
	"regexp"
	"strings"
)

var (
	reSyslogPri  = regexp.MustCompile(`^<\d{1,3}>`)
	reSyslog3164 = regexp.MustCompile(`^[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2} \S+ `)
	reSyslogISO  = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})? \S+ [\w./\-]+(?:\[\d+\])?: `)
	reAccess     = regexp.MustCompile(`^\S+ \S+ \S+ \[[^\]]+\] "[A-Z]+ [^"]*" \d{3} `)
)

// Detect guesses the format of a sample (first bytes of a file).
func Detect(sample []byte, name string) string {
	s := bytes.TrimLeft(sample, "\xef\xbb\xbf \t\r\n")
	lname := strings.ToLower(name)
	if len(s) == 0 {
		return "text"
	}
	if bytes.HasPrefix(s, []byte("<?xml")) || bytes.HasPrefix(s, []byte("<Event")) || bytes.HasPrefix(s, []byte("<Events")) {
		return "winxml"
	}
	if bytes.HasPrefix(s, []byte("#separator")) || bytes.Contains(s[:min(len(s), 400)], []byte("#fields\t")) {
		return "zeek"
	}
	if s[0] == '{' || s[0] == '[' {
		head := string(s[:min(len(s), 4096)])
		if strings.Contains(head, `"Records"`) || (strings.Contains(head, `"eventVersion"`) && strings.Contains(head, `"eventSource"`)) {
			return "cloudtrail"
		}
		return "ndjson"
	}
	lines := strings.Split(string(sample), "\n")
	if len(lines) > 1 { // last line may be cut off by the peek window
		lines = lines[:len(lines)-1]
	}
	var cef, leef, sys, acc, n int
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		n++
		if n > 30 {
			break
		}
		switch {
		case strings.Contains(l, "CEF:") && cefIdx(l) >= 0:
			cef++
		case strings.Contains(l, "LEEF:"):
			leef++
		case reAccess.MatchString(l):
			acc++
		case reSyslogPri.MatchString(l) || reSyslog3164.MatchString(l) || reSyslogISO.MatchString(l):
			sys++
		}
	}
	half := (n + 1) / 2
	switch {
	case n > 0 && cef >= half:
		return "cef"
	case n > 0 && leef >= half:
		return "leef"
	case n > 0 && acc >= half:
		return "apache"
	case n > 0 && sys >= half:
		return "syslog"
	}
	if strings.HasSuffix(lname, ".csv") || looksCSV(lines) {
		return "csv"
	}
	return "text"
}

func cefIdx(l string) int { return strings.Index(l, "CEF:") }

func looksCSV(lines []string) bool {
	var rows [][]string
	for _, l := range lines {
		if strings.TrimSpace(l) != "" {
			rows = append(rows, []string{l})
		}
		if len(rows) >= 5 {
			break
		}
	}
	if len(rows) < 2 {
		return false
	}
	cols := -1
	for _, r := range rows {
		rd := csv.NewReader(strings.NewReader(r[0]))
		rd.LazyQuotes = true
		rec, err := rd.Read()
		if err != nil || len(rec) < 2 {
			return false
		}
		if cols == -1 {
			cols = len(rec)
		} else if len(rec) != cols {
			return false
		}
	}
	return true
}
