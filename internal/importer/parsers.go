package importer

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/3tternp/tracewire/internal/store"
)

// ---- JSON / Suricata ----

func parseJSONLines(r io.Reader, res *Result, emit func(store.Event)) error {
	br := bufio.NewReaderSize(r, 1<<16)
	first, _ := br.Peek(1)
	if len(first) > 0 && first[0] == '[' { // JSON array of objects
		var arr []map[string]any
		if err := json.NewDecoder(br).Decode(&arr); err != nil {
			return err
		}
		for _, m := range arr {
			res.Lines++
			emit(fromJSON(m))
		}
		return nil
	}
	return parseLines(br, res, func(l string) (store.Event, bool) {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) != nil {
			return store.Event{}, false
		}
		return fromJSON(m), true
	}, emit)
}

func str(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}

// flatten turns nested JSON into dotted keys so every value is searchable.
func flatten(prefix string, v any, out map[string]string) {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			flatten(p, x, out)
		}
	case []any:
		if len(t) > 0 {
			if _, isMap := t[0].(map[string]any); !isMap {
				parts := make([]string, 0, len(t))
				for _, x := range t {
					parts = append(parts, str(x))
				}
				out[prefix] = strings.Join(parts, ",")
				return
			}
		}
		for i, x := range t {
			flatten(prefix+"."+strconv.Itoa(i), x, out)
		}
	default:
		out[prefix] = str(v)
	}
}

func parseTime(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && f > 1e8 {
		switch {
		case f > 1e17:
			return time.Unix(0, int64(f)).UTC()
		case f > 1e14:
			return time.UnixMicro(int64(f)).UTC()
		case f > 1e11:
			return time.UnixMilli(int64(f)).UTC()
		}
		return time.Unix(int64(f), int64((f-float64(int64(f)))*1e9)).UTC()
	}
	for _, l := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.999999999-0700", "2006-01-02T15:04:05-0700", "2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05", "2006-01-02T15:04:05", "2006/01/02 15:04:05", "02/Jan/2006:15:04:05 -0700", "Jan _2 15:04:05 2006", time.RFC1123Z, time.RFC1123, "1/2/2006 15:04:05", "1/2/2006 3:04:05 PM"} {
		if t, err := time.Parse(l, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func fromJSON(m map[string]any) store.Event {
	flat := map[string]string{}
	flatten("", m, flat)
	e := store.Event{Fields: map[string]string{}}
	take := func(dst *string, keys ...string) {
		for _, k := range keys {
			if v, ok := flat[k]; ok && v != "" {
				*dst = v
				delete(flat, k)
				return
			}
		}
	}
	var ts string
	take(&ts, "timestamp", "@timestamp", "time", "Time", "eventTime", "ts", "_time", "EventTime", "date")
	e.Time = parseTime(ts)
	take(&e.Host, "host", "hostname", "host.name", "Computer", "computer", "agent.hostname", "dest_host")
	take(&e.Msg, "message", "msg", "Message", "log", "event.original", "alert.signature", "raw")
	var lvl string
	take(&lvl, "level", "severity", "Level", "log.level", "loglevel")
	e.Level = strings.ToLower(lvl)
	e.Source = "json"
	if et, ok := flat["event_type"]; ok && (flat["src_ip"] != "" || flat["dest_ip"] != "") { // Suricata EVE
		e.Source = "suricata"
		if e.Msg == "" {
			e.Msg = et + " " + flat["src_ip"] + " -> " + flat["dest_ip"]
		}
		if sev, ok := flat["alert.severity"]; ok {
			e.Level = map[string]string{"1": "critical", "2": "high", "3": "medium"}[sev]
			if e.Level == "" {
				e.Level = "low"
			}
		}
	}
	if e.Msg == "" {
		keys := []string{"event_type", "action", "type", "name", "eventName"}
		for _, k := range keys {
			if v := flat[k]; v != "" {
				e.Msg = v
				break
			}
		}
	}
	e.Fields = flat
	return e
}

// ---- CloudTrail ----

func parseCloudTrail(r io.Reader, res *Result, emit func(store.Event)) error {
	var doc struct {
		Records []map[string]any `json:"Records"`
	}
	b, err := io.ReadAll(io.LimitReader(r, 512<<20))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, &doc); err != nil || doc.Records == nil {
		var arr []map[string]any
		if json.Unmarshal(b, &arr) != nil {
			if err == nil {
				err = fmt.Errorf("no Records array")
			}
			return err
		}
		doc.Records = arr
	}
	for _, rec := range doc.Records {
		res.Lines++
		ev := fromJSON(rec)
		ev.Source = "cloudtrail"
		ev.Msg = str(rec["eventSource"]) + ":" + str(rec["eventName"])
		if v := str(rec["sourceIPAddress"]); v != "" {
			ev.Fields["src_ip"] = v
		}
		if arn := ev.Fields["userIdentity.arn"]; arn != "" {
			ev.Fields["user"] = arn
		}
		if ec := str(rec["errorCode"]); ec != "" {
			ev.Level = "warn"
			ev.Msg += " " + ec
		}
		if ev.Host == "" {
			ev.Host = str(rec["awsRegion"])
		}
		emit(ev)
	}
	return nil
}

// ---- CEF / LEEF ----

var reKV = regexp.MustCompile(`(\w+)=`)

func splitHeader(s string, n int) []string {
	var parts []string
	var cur strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && i+1 < len(s) {
			cur.WriteByte(s[i+1])
			i++
			continue
		}
		if c == '|' && len(parts) < n-1 {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	return append(parts, cur.String())
}

// kvPairs parses "a=b c=d e=f g" where values may contain spaces.
func kvPairs(ext string, sep byte) map[string]string {
	out := map[string]string{}
	if sep == '\t' {
		for _, p := range strings.Split(ext, "\t") {
			if k, v, ok := strings.Cut(p, "="); ok {
				out[strings.TrimSpace(k)] = v
			}
		}
		return out
	}
	idx := reKV.FindAllStringSubmatchIndex(ext, -1)
	var starts []int
	for _, m := range idx { // a key must start the string or follow a space
		if m[0] == 0 || ext[m[0]-1] == ' ' {
			starts = append(starts, m[0])
		}
	}
	for n, st := range starts {
		end := len(ext)
		if n+1 < len(starts) {
			end = starts[n+1]
		}
		k, v, _ := strings.Cut(ext[st:end], "=")
		out[k] = strings.ReplaceAll(strings.TrimSpace(v), `\=`, "=")
	}
	return out
}

var cefSev = map[string]string{"0": "info", "1": "info", "2": "info", "3": "low", "4": "low", "5": "medium", "6": "medium", "7": "high", "8": "high", "9": "critical", "10": "critical", "low": "low", "medium": "medium", "high": "high", "very-high": "critical", "unknown": "info"}

func parseCEF(l string) (store.Event, bool) {
	i := strings.Index(l, "CEF:")
	if i < 0 {
		return store.Event{}, false
	}
	pre := strings.TrimSpace(l[:i])
	h := splitHeader(l[i+4:], 8)
	if len(h) < 8 {
		return store.Event{}, false
	}
	e := store.Event{Source: "cef", Msg: h[5], Level: cefSev[strings.ToLower(h[6])], Fields: map[string]string{"cef.vendor": h[1], "cef.product": h[2], "cef.signature": h[4]}}
	kv := kvPairs(h[7], ' ')
	cefMap(e.Fields, kv)
	e.Time = parseTime(firstOf(kv, "rt", "start", "end", "deviceReceiptTime"))
	e.Host = firstOf(kv, "dvchost", "dhost", "shost", "deviceHostName")
	if e.Time.IsZero() && pre != "" {
		if f := strings.Fields(pre); len(f) >= 3 {
			e.Time = parseTime(strings.Join(f[:3], " ") + " " + strconv.Itoa(time.Now().UTC().Year()))
		}
	}
	return e, true
}

func firstOf(m map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := m[k]; v != "" {
			return v
		}
	}
	return ""
}

func cefMap(dst, kv map[string]string) {
	names := map[string]string{"src": "src_ip", "dst": "dest_ip", "spt": "src_port", "dpt": "dest_port", "suser": "src_user", "duser": "dest_user", "act": "action", "proto": "proto", "request": "url", "app": "app", "fname": "file", "fileHash": "file_hash", "cs1": "cs1", "cs2": "cs2", "cs3": "cs3", "msg": "detail", "outcome": "outcome", "cat": "category"}
	for k, v := range kv {
		if n, ok := names[k]; ok {
			dst[n] = v
		} else {
			dst["cef."+k] = v
		}
	}
}

func parseLEEF(l string) (store.Event, bool) {
	i := strings.Index(l, "LEEF:")
	if i < 0 {
		return store.Event{}, false
	}
	body := l[i+5:]
	h := splitHeader(body, 6)
	if len(h) < 6 {
		return store.Event{}, false
	}
	sep := byte('\t')
	if strings.HasPrefix(h[0], "2.") && strings.Contains(h[5], "\t") == false {
		sep = ' '
	}
	kv := kvPairs(h[5], sep)
	e := store.Event{Source: "leef", Msg: h[4], Fields: map[string]string{"leef.vendor": h[1], "leef.product": h[2]}}
	for k, v := range kv {
		switch k {
		case "src":
			e.Fields["src_ip"] = v
		case "dst":
			e.Fields["dest_ip"] = v
		case "srcPort":
			e.Fields["src_port"] = v
		case "dstPort":
			e.Fields["dest_port"] = v
		case "usrName":
			e.Fields["user"] = v
		case "devTime":
			e.Time = parseTime(v)
		case "sev":
			e.Level = cefSev[v]
		default:
			e.Fields["leef."+k] = v
		}
	}
	return e, true
}

// ---- syslog / auth.log ----

var (
	reSys3164 = regexp.MustCompile(`^(?:<(\d{1,3})>)?([A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}) (\S+) ([^\s:\[]+)(?:\[(\d+)\])?: ?(.*)$`)
	reSysISO  = regexp.MustCompile(`^(?:<(\d{1,3})>(?:\d )?)?(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?) (\S+) ([^\s:\[]+)(?:\[(\d+)\])?:? ?(.*)$`)
)

var sevNames = []string{"emergency", "alert", "critical", "error", "warning", "notice", "info", "debug"}

func parseSyslogLine(l string, year int) (store.Event, bool) {
	m := reSys3164.FindStringSubmatch(l)
	iso := false
	if m == nil {
		m = reSysISO.FindStringSubmatch(l)
		iso = true
	}
	if m == nil {
		return store.Event{}, false
	}
	e := store.Event{Source: "syslog", Host: m[3], Msg: m[6], Fields: map[string]string{"program": m[4]}}
	if m[5] != "" {
		e.Fields["pid"] = m[5]
	}
	if m[1] != "" {
		if p, err := strconv.Atoi(m[1]); err == nil {
			e.Level = sevNames[p&7]
			e.Fields["facility"] = strconv.Itoa(p >> 3)
		}
	}
	if iso {
		e.Time = parseTime(strings.Replace(m[2], ",", ".", 1))
	} else {
		e.Time = parseTime(strings.Join(strings.Fields(m[2]), " ") + " " + strconv.Itoa(year))
		if e.Time.IsZero() {
			e.Time, _ = time.Parse("Jan _2 15:04:05 2006", m[2]+" "+strconv.Itoa(year))
		}
	}
	return e, true
}

// ---- Apache / nginx ----

var reAccessFull = regexp.MustCompile(`^(\S+) \S+ (\S+) \[([^\]]+)\] "(\S+) (\S+)(?: ([^"]*))?" (\d{3}) (\S+)(?: "([^"]*)" "([^"]*)")?`)

func parseAccessLog(l string) (store.Event, bool) {
	m := reAccessFull.FindStringSubmatch(l)
	if m == nil {
		return store.Event{}, false
	}
	e := store.Event{Source: "access", Time: parseTime(m[3]), Msg: m[4] + " " + m[5] + " " + m[7], Fields: map[string]string{"src_ip": m[1], "method": m[4], "path": m[5], "status": m[7], "bytes": m[8]}}
	if m[2] != "-" {
		e.Fields["user"] = m[2]
	}
	if m[9] != "" && m[9] != "-" {
		e.Fields["referer"] = m[9]
	}
	if m[10] != "" && m[10] != "-" {
		e.Fields["user_agent"] = m[10]
	}
	switch {
	case strings.HasPrefix(m[7], "5"):
		e.Level = "error"
	case strings.HasPrefix(m[7], "4"):
		e.Level = "warning"
	default:
		e.Level = "info"
	}
	return e, true
}

// ---- Windows Event XML ----

type winEvent struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		EventID     string `xml:"EventID"`
		Level       string `xml:"Level"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
		Computer string `xml:"Computer"`
		Channel  string `xml:"Channel"`
	} `xml:"System"`
	EventData struct {
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
	UserData struct {
		Inner string `xml:",innerxml"`
	} `xml:"UserData"`
}

var winLevels = map[string]string{"1": "critical", "2": "error", "3": "warning", "4": "info", "5": "debug", "0": "info"}

func parseWinXML(r io.Reader, res *Result, emit func(store.Event)) error {
	d := xml.NewDecoder(r)
	d.Strict = false
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "Event" {
			continue
		}
		var w winEvent
		if err := d.DecodeElement(&w, &se); err != nil {
			res.Skipped++
			continue
		}
		res.Lines++
		e := store.Event{Source: "winevent", Host: w.System.Computer, Level: winLevels[w.System.Level], Time: parseTime(w.System.TimeCreated.SystemTime), Fields: map[string]string{"event_id": strings.TrimSpace(w.System.EventID), "provider": w.System.Provider.Name, "channel": w.System.Channel}}
		var parts []string
		for i, dt := range w.EventData.Data {
			v := strings.TrimSpace(dt.Value)
			k := dt.Name
			if k == "" {
				k = "data" + strconv.Itoa(i)
			}
			e.Fields[k] = v
			if v != "" && v != "-" && len(parts) < 6 {
				parts = append(parts, k+"="+v)
			}
		}
		e.Msg = "EventID " + e.Fields["event_id"] + " " + w.System.Provider.Name
		if len(parts) > 0 {
			e.Msg += ": " + strings.Join(parts, " ")
		}
		if ip := e.Fields["IpAddress"]; ip != "" {
			e.Fields["src_ip"] = ip
		}
		if u := firstOf(e.Fields, "TargetUserName", "SubjectUserName", "User"); u != "" {
			e.Fields["user"] = u
		}
		WinProcess(e.Fields)
		emit(e)
	}
}

// WinProcess adds the normalised pid/ppid/process/cmd fields the Attack Chains
// view links on. Security 4688 names the child NewProcessId and its creator
// ProcessId; Sysmon uses ProcessId and ParentProcessId. Ids may be hex.
func WinProcess(f map[string]string) {
	pid, ppid, img := f["ProcessId"], f["ParentProcessId"], f["Image"]
	if f["NewProcessId"] != "" {
		pid, ppid, img = f["NewProcessId"], f["ProcessId"], f["NewProcessName"]
	}
	num := func(s string) string {
		base := 10
		if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
			s, base = s[2:], 16
		}
		n, err := strconv.ParseUint(s, base, 64)
		if err != nil {
			return ""
		}
		return strconv.FormatUint(n, 10)
	}
	if pid = num(pid); pid == "" {
		return
	}
	f["pid"] = pid
	if v := num(ppid); v != "" {
		f["ppid"] = v
	}
	if i := strings.LastIndexAny(img, `\/`); i >= 0 {
		img = img[i+1:]
	}
	if img != "" {
		f["process"] = img
	}
	if c := f["CommandLine"]; c != "" {
		f["cmd"] = c
	}
}

// ---- Zeek TSV ----

func parseZeek(r io.Reader, res *Result, emit func(store.Event)) error {
	var fields []string
	path, unset, empty := "zeek", "-", "(empty)"
	sep := "\t"
	return parseLines(r, res, func(l string) (store.Event, bool) {
		if strings.HasPrefix(l, "#") {
			res.Lines--
			res.Skipped--
			switch {
			case strings.HasPrefix(l, "#separator"):
				if strings.Contains(l, `\x09`) {
					sep = "\t"
				}
			case strings.HasPrefix(l, "#fields"):
				fields = strings.Split(l, sep)[1:]
			case strings.HasPrefix(l, "#path"):
				path = strings.TrimSpace(strings.TrimPrefix(l, "#path"))
			case strings.HasPrefix(l, "#unset_field"):
				unset = strings.TrimSpace(strings.TrimPrefix(l, "#unset_field"))
			case strings.HasPrefix(l, "#empty_field"):
				empty = strings.TrimSpace(strings.TrimPrefix(l, "#empty_field"))
			}
			return store.Event{}, false
		}
		if fields == nil {
			return store.Event{}, false
		}
		cols := strings.Split(l, sep)
		e := store.Event{Source: "zeek:" + path, Fields: map[string]string{}}
		for i, f := range fields {
			if i >= len(cols) || cols[i] == unset || cols[i] == empty {
				continue
			}
			e.Fields[f] = cols[i]
		}
		e.Time = parseTime(e.Fields["ts"])
		delete(e.Fields, "ts")
		if v := e.Fields["id.orig_h"]; v != "" {
			e.Fields["src_ip"] = v
		}
		if v := e.Fields["id.resp_h"]; v != "" {
			e.Fields["dest_ip"] = v
		}
		e.Msg = path
		for _, k := range []string{"query", "host", "uri", "server_name", "method", "service", "note", "msg", "name"} {
			if v := e.Fields[k]; v != "" {
				e.Msg += " " + v
			}
		}
		if e.Fields["src_ip"] != "" {
			e.Msg += " " + e.Fields["src_ip"] + " -> " + e.Fields["dest_ip"]
		}
		return e, true
	}, emit)
}

// ---- CSV ----

func parseCSV(r io.Reader, res *Result, emit func(store.Event)) error {
	rd := csv.NewReader(r)
	rd.LazyQuotes = true
	rd.FieldsPerRecord = -1
	rd.TrimLeadingSpace = true
	hdr, err := rd.Read()
	if err != nil {
		return err
	}
	for i := range hdr {
		hdr[i] = strings.TrimSpace(hdr[i])
	}
	lower := func(s string) string { return strings.ToLower(strings.ReplaceAll(s, " ", "")) }
	find := func(names ...string) int {
		for _, n := range names {
			for i, h := range hdr {
				if lower(h) == n {
					return i
				}
			}
		}
		return -1
	}
	ti := find("time", "timestamp", "@timestamp", "_time", "date", "datetime", "eventtime", "timecreated", "timegenerated")
	mi := find("message", "msg", "description", "event", "eventmessage", "details", "summary")
	hi := find("host", "hostname", "computer", "computername", "device", "machine")
	li := find("level", "severity", "loglevel", "levelname")
	for {
		rec, err := rd.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			res.Skipped++
			continue
		}
		res.Lines++
		e := store.Event{Source: "csv", Fields: map[string]string{}}
		for i, v := range rec {
			if i >= len(hdr) || v == "" || i == ti || i == mi || i == hi || i == li {
				continue
			}
			e.Fields[hdr[i]] = v
		}
		get := func(i int) string {
			if i >= 0 && i < len(rec) {
				return rec[i]
			}
			return ""
		}
		e.Time, e.Msg, e.Host, e.Level = parseTime(get(ti)), get(mi), get(hi), strings.ToLower(get(li))
		if e.Msg == "" {
			var kv []string
			for _, h := range hdr {
				if v := e.Fields[h]; v != "" && len(kv) < 6 {
					kv = append(kv, h+"="+v)
				}
			}
			e.Msg = strings.Join(kv, " ")
		}
		emit(e)
	}
}
