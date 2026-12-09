package intel

import (
	"bufio"
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxFeedBytes = 64 << 20

var reCIDR = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b|\b(?:[0-9a-fA-F:]+:+)+[0-9a-fA-F]*/\d{1,3}\b`)

// ParseFeed converts a downloaded feed body into IOCs according to its format:
//
//	lines        first token of each non-comment line, typed as the source's first IOC type
//	scan         every IOC found anywhere in the text (any type the source declares)
//	csv:N[:D]    column N (0-based) of a CSV/delimited file, optional single-char delimiter D
//	cidr         IPv4/IPv6 CIDR blocks (or bare IPs / "start end" ranges treated as host IPs)
//	hosts        hosts-file style: second token is the domain
func ParseFeed(src Source, r io.Reader) ([]IOC, error) {
	typ := ""
	if len(src.IOCs) > 0 {
		typ = src.IOCs[0]
	}
	format, arg, _ := strings.Cut(src.Format, ":")
	var out []IOC
	seen := map[string]bool{}
	add := func(t, v string) {
		v = Normalize(t, v)
		if v == "" {
			return
		}
		k := t + "|" + v
		if !seen[k] {
			seen[k] = true
			out = append(out, IOC{t, v})
		}
	}
	valid := func(t, v string) bool {
		switch t {
		case TypeIP:
			_, err := netip.ParseAddr(v)
			return err == nil
		case TypeHash, TypeDomain, TypeURL, TypeEmail, TypeCVE:
			return v != "" && TypeOf(v) != ""
		}
		return false
	}
	sc := bufio.NewScanner(io.LimitReader(r, maxFeedBytes))
	sc.Buffer(make([]byte, 1<<20), 4<<20)

	if format == "csv" {
		col, delim := 0, ','
		colStr, d, hasD := strings.Cut(arg, ":")
		col, _ = strconv.Atoi(colStr)
		if hasD && d != "" {
			delim = rune(d[0])
		}
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			rd := csv.NewReader(strings.NewReader(line))
			rd.Comma = delim
			rd.LazyQuotes = true
			rd.FieldsPerRecord = -1
			rec, err := rd.Read()
			if err != nil || col >= len(rec) {
				continue
			}
			v := strings.TrimSpace(rec[col])
			if valid(typ, Normalize(typ, v)) {
				add(typ, v)
			}
		}
		return out, sc.Err()
	}

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//") {
			continue
		}
		switch format {
		case "scan":
			for _, i := range ExtractIOCs(line) {
				if src.Handles(i.Type) || (i.Type == TypeIP && src.Handles(TypeIP)) {
					add(i.Type, i.Value)
				}
			}
		case "cidr":
			if m := reCIDR.FindAllString(line, -1); len(m) > 0 {
				for _, c := range m {
					add(TypeIP, c)
				}
				continue
			}
			f := strings.Fields(strings.NewReplacer(";", " ", ",", " ").Replace(line))
			if len(f) == 0 {
				continue
			}
			if _, err := netip.ParseAddr(f[0]); err == nil {
				// DShield-style "start end prefix": use start/prefix when a numeric prefix follows.
				if len(f) >= 3 {
					if bits, err := strconv.Atoi(f[2]); err == nil && bits >= 8 && bits <= 32 {
						add(TypeIP, fmt.Sprintf("%s/%d", f[0], bits))
						continue
					}
				}
				add(TypeIP, f[0])
			}
		case "hosts":
			f := strings.Fields(line)
			if len(f) >= 2 && (f[0] == "0.0.0.0" || f[0] == "127.0.0.1" || f[0] == "::1") {
				if f[1] != "localhost" && valid(TypeDomain, f[1]) {
					add(TypeDomain, f[1])
				}
			} else if len(f) == 1 && valid(TypeDomain, f[0]) {
				add(TypeDomain, f[0])
			}
		default: // lines
			tok := strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '\t' || r == ',' || r == ';' })
			if len(tok) == 0 {
				continue
			}
			v := tok[0]
			if typ == TypeIP && strings.Contains(v, ":") && !strings.Contains(v, "::") && strings.Count(v, ":") == 1 {
				v = strings.SplitN(v, ":", 2)[0] // ip:port
			}
			if typ == TypeURL {
				v = strings.TrimSpace(line)
			}
			if valid(typ, Normalize(typ, v)) || (typ == TypeIP && strings.Contains(v, "/")) {
				add(typ, v)
			}
		}
	}
	return out, sc.Err()
}

// SyncResult reports the outcome of syncing one feed.
type SyncResult struct {
	ID      string `json:"id"`
	OK      bool   `json:"ok"`
	IOCs    int    `json:"iocs"`
	Error   string `json:"error,omitempty"`
	Elapsed string `json:"elapsed"`
}

// Syncer downloads feeds into a directory and the live index.
type Syncer struct {
	Dir    string
	Index  *Index
	Client *http.Client
	Par    int
}

func (s *Syncer) one(ctx context.Context, src Source) SyncResult {
	t0 := time.Now()
	res := SyncResult{ID: src.ID}
	defer func() { res.Elapsed = time.Since(t0).Round(time.Millisecond).String() }()
	req, err := http.NewRequestWithContext(ctx, "GET", src.URL, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req.Header.Set("User-Agent", "tracewire-intel-sync/1.0")
	cl := s.Client
	if cl == nil {
		cl = &http.Client{Timeout: 90 * time.Second}
	}
	resp, err := cl.Do(req)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		res.Error = "HTTP " + resp.Status
		return res
	}
	iocs, err := ParseFeed(src, resp.Body)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	if len(iocs) == 0 {
		res.Error = "no indicators parsed (format changed or feed empty)"
		return res
	}
	if err := SaveSource(s.Dir, src.ID, iocs); err != nil {
		res.Error = err.Error()
		return res
	}
	s.Index.Drop(src.ID)
	for _, i := range iocs {
		s.Index.Add(src.ID, i.Type, i.Value)
	}
	res.OK, res.IOCs = true, len(iocs)
	return res
}

// Sync downloads the given feed sources concurrently.
func (s *Syncer) Sync(ctx context.Context, srcs []Source) []SyncResult {
	par := s.Par
	if par <= 0 {
		par = 6
	}
	out := make([]SyncResult, len(srcs))
	sem := make(chan struct{}, par)
	var wg sync.WaitGroup
	for i, src := range srcs {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, src Source) {
			defer wg.Done()
			defer func() { <-sem }()
			out[i] = s.one(ctx, src)
		}(i, src)
	}
	wg.Wait()
	return out
}
