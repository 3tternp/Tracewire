// Package ingest turns raw input (JSON, NDJSON, syslog) into store events.
package ingest

import (
	"bufio"
	"encoding/json"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/3tternp/tracewire/internal/store"
)

// ParseJSON reads one JSON object or NDJSON stream. Unknown keys become Fields.
func ParseJSON(r io.Reader) ([]store.Event, error) {
	var out []store.Event
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var raw map[string]any
		if err := json.Unmarshal([]byte(line), &raw); err != nil {
			return nil, err
		}
		out = append(out, fromMap(raw))
	}
	return out, sc.Err()
}

func fromMap(raw map[string]any) store.Event {
	e := store.Event{Fields: map[string]string{}}
	for k, v := range raw {
		s := toString(v)
		switch k {
		case "time", "timestamp", "@timestamp":
			if t, err := time.Parse(time.RFC3339, s); err == nil {
				e.Time = t.UTC()
			}
		case "source":
			e.Source = s
		case "host", "hostname":
			e.Host = s
		case "level", "severity":
			e.Level = strings.ToLower(s)
		case "msg", "message":
			e.Msg = s
		default:
			e.Fields[k] = s
		}
	}
	if e.Source == "" {
		e.Source = "http"
	}
	return e
}

func toString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case nil:
		return ""
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}

var syslogRe = regexp.MustCompile(`^<(\d+)>(?:\d )?(?:[A-Z][a-z]{2} +\d+ [\d:]{8}|\S+T\S+) (\S+) ([^:\[ ]+)(?:\[\d+\])?: ?(.*)$`)

var sevNames = []string{"emerg", "alert", "crit", "error", "warning", "notice", "info", "debug"}

// ParseSyslog handles RFC3164-style lines: "<34>Oct 11 22:14:15 host app[1]: msg".
// Lines that do not match are kept whole as the message.
func ParseSyslog(line string) store.Event {
	line = strings.TrimSpace(line)
	m := syslogRe.FindStringSubmatch(line)
	if m == nil {
		return store.Event{Source: "syslog", Msg: line}
	}
	pri := 0
	for _, c := range m[1] {
		pri = pri*10 + int(c-'0')
	}
	return store.Event{
		Source: "syslog", Host: m[2], Level: sevNames[pri&7],
		Msg: m[4], Fields: map[string]string{"program": m[3]},
	}
}
