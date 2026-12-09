// Package importer loads offline log files (exports, archives, captures) into events.
//
// Format is auto-detected from the content unless forced. Supported: json/ndjson,
// cloudtrail, suricata (eve.json), cef, leef, syslog (RFC3164/5424 and auth.log style),
// apache/nginx access logs, windows event XML (wevtutil / Sysmon exports), zeek TSV,
// csv, and plain text. .gz and .zip containers are unwrapped.
package importer

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/3tternp/tracewire/internal/store"
)

// Options tune an import.
type Options struct {
	Format string // "" or "auto" to detect
	Source string // overrides Event.Source when set
	Host   string // default host when the record has none
	Year   int    // year for syslog lines that omit it (default: current year)
	Max    int    // max events per file (default 2,000,000)
	Origin string // recorded in import.origin (e.g. the SMB share a file came from)
}

// Result summarises one file.
type Result struct {
	File    string `json:"file"`
	Format  string `json:"format"`
	Lines   int    `json:"lines"`
	Events  int    `json:"events"`
	Skipped int    `json:"skipped"`
	Error   string `json:"error,omitempty"`
}

// Formats lists the accepted values for Options.Format.
var Formats = []string{"auto", "ndjson", "cloudtrail", "suricata", "cef", "leef", "syslog", "apache", "winxml", "zeek", "csv", "text"}

const maxZipBytes = 256 << 20

// File imports one named stream, unwrapping gzip/zip, calling emit per event.
func File(name string, r io.Reader, o Options, emit func(store.Event)) []Result {
	br := bufio.NewReaderSize(r, 1<<16)
	head, _ := br.Peek(4)
	switch {
	case len(head) >= 2 && head[0] == 0x1f && head[1] == 0x8b:
		gz, err := gzip.NewReader(br)
		if err != nil {
			return []Result{{File: name, Error: err.Error()}}
		}
		defer gz.Close()
		return File(strings.TrimSuffix(name, ".gz"), gz, o, emit)
	case len(head) >= 4 && string(head) == "PK\x03\x04":
		data, err := io.ReadAll(io.LimitReader(br, maxZipBytes+1))
		if err != nil || len(data) > maxZipBytes {
			return []Result{{File: name, Error: "zip too large or unreadable (limit 256MB)"}}
		}
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return []Result{{File: name, Error: err.Error()}}
		}
		var out []Result
		for _, f := range zr.File {
			if f.FileInfo().IsDir() {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				out = append(out, Result{File: name + "/" + f.Name, Error: err.Error()})
				continue
			}
			out = append(out, File(name+"/"+f.Name, io.LimitReader(rc, maxZipBytes), o, emit)...)
			rc.Close()
		}
		return out
	}
	res := Result{File: name}
	if o.Max <= 0 {
		o.Max = 2_000_000
	}
	if o.Year == 0 {
		o.Year = time.Now().UTC().Year()
	}
	format := strings.ToLower(o.Format)
	var sample []byte
	if format == "" || format == "auto" {
		sample, _ = br.Peek(1 << 16)
		format = Detect(sample, name)
	}
	res.Format = format
	count := func(ev store.Event) {
		if res.Events >= o.Max {
			res.Skipped++
			return
		}
		if o.Source != "" {
			ev.Source = o.Source
		}
		if ev.Host == "" {
			ev.Host = o.Host
		}
		if ev.Fields == nil {
			ev.Fields = map[string]string{}
		}
		ev.Fields["import.file"] = name
		ev.Fields["import.format"] = format
		if o.Origin != "" {
			ev.Fields["import.origin"] = o.Origin
		}
		res.Events++
		emit(ev)
	}
	var err error
	switch format {
	case "ndjson", "suricata":
		err = parseJSONLines(br, &res, count)
	case "cloudtrail":
		err = parseCloudTrail(br, &res, count)
	case "cef":
		err = parseLines(br, &res, func(l string) (store.Event, bool) { return parseCEF(l) }, count)
	case "leef":
		err = parseLines(br, &res, func(l string) (store.Event, bool) { return parseLEEF(l) }, count)
	case "syslog":
		err = parseLines(br, &res, func(l string) (store.Event, bool) { return parseSyslogLine(l, o.Year) }, count)
	case "apache":
		err = parseLines(br, &res, parseAccessLog, count)
	case "winxml":
		err = parseWinXML(br, &res, count)
	case "zeek":
		err = parseZeek(br, &res, count)
	case "csv":
		err = parseCSV(br, &res, count)
	case "text":
		err = parseLines(br, &res, func(l string) (store.Event, bool) {
			return store.Event{Source: "text", Msg: l}, true
		}, count)
	default:
		err = fmt.Errorf("unknown format %q (valid: %s)", format, strings.Join(Formats, ", "))
	}
	if err != nil {
		res.Error = err.Error()
	}
	return []Result{res}
}

// parseLines drives line-oriented parsers.
func parseLines(r io.Reader, res *Result, f func(string) (store.Event, bool), emit func(store.Event)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		l := strings.TrimRight(sc.Text(), "\r")
		if strings.TrimSpace(l) == "" {
			continue
		}
		res.Lines++
		ev, ok := f(l)
		if !ok {
			res.Skipped++
			continue
		}
		emit(ev)
	}
	return sc.Err()
}
