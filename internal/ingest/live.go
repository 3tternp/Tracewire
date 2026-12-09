package ingest

import (
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/3tternp/tracewire/internal/importer"
	"github.com/3tternp/tracewire/internal/logparse"
	"github.com/3tternp/tracewire/internal/store"
)

// Pipeline turns one raw line, from any live channel, into an event. Order:
//  1. a JSON object (Windows agents, journald, Elastic-style shippers)
//  2. the parser registry: user-defined parsers first, then the built-in ones
//  3. the same registry on the payload inside a syslog header
//  4. the offline importer's format detection (syslog, CEF, LEEF, access logs…)
//
// Lines nothing recognises are kept whole, so no log is ever dropped.
type Pipeline struct {
	Reg *logparse.Registry

	mu        sync.Mutex
	channels  map[string]*chanStat
	listeners map[string]*ListenerInfo
}

type chanStat struct {
	Lines  atomic.Int64
	Parsed atomic.Int64 // matched a parser or a known format
	Last   atomic.Int64
}

// ListenerInfo describes a running live input.
type ListenerInfo struct {
	Name  string `json:"name"`
	Proto string `json:"proto"`
	Addr  string `json:"addr"`
}

// ChannelStats is the per-channel counters shown in the UI.
type ChannelStats struct {
	Channel string    `json:"channel"`
	Lines   int64     `json:"lines"`
	Parsed  int64     `json:"parsed"`
	Last    time.Time `json:"last,omitempty"`
}

func NewPipeline(reg *logparse.Registry) *Pipeline {
	if reg == nil {
		reg = logparse.NewRegistry()
	}
	return &Pipeline{Reg: reg, channels: map[string]*chanStat{}, listeners: map[string]*ListenerInfo{}}
}

// RegisterListener records a live input for the status page.
func (p *Pipeline) RegisterListener(l ListenerInfo) {
	p.mu.Lock()
	p.listeners[l.Name] = &l
	p.mu.Unlock()
}

func (p *Pipeline) stat(ch string) *chanStat {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.channels[ch]
	if s == nil {
		s = &chanStat{}
		p.channels[ch] = s
	}
	return s
}

// Status returns the listeners and per-channel counters.
func (p *Pipeline) Status() ([]ListenerInfo, []ChannelStats) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var ls []ListenerInfo
	for _, l := range p.listeners {
		ls = append(ls, *l)
	}
	var cs []ChannelStats
	for ch, s := range p.channels {
		c := ChannelStats{Channel: ch, Lines: s.Lines.Load(), Parsed: s.Parsed.Load()}
		if t := s.Last.Load(); t > 0 {
			c.Last = time.Unix(t, 0).UTC()
		}
		cs = append(cs, c)
	}
	return ls, cs
}

var (
	rePri     = regexp.MustCompile(`^<(\d{1,3})>(?:\d )?`)
	reTag     = regexp.MustCompile(`^[A-Za-z][\w./\-]*(?:\[\d+\])?:\s+`)
	reSyslogH = regexp.MustCompile(`^(?:(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})|(?P<iso>\d{4}-\d{2}-\d{2}T\S+))\s+(?P<host>\S+)\s+`)
)

// Parse reads one line. via names what understood it: a parser id, "json",
// an importer format, or "raw" when the line was kept whole.
func (p *Pipeline) Parse(line, channel string, now time.Time) (ev store.Event, via string) {
	line = strings.TrimSpace(strings.TrimRight(line, "\x00"))
	st := p.stat(channel)
	st.Lines.Add(1)
	st.Last.Store(now.Unix())
	defer func() {
		if ev.Time.IsZero() {
			ev.Time = now
		}
		if ev.Source == "" {
			ev.Source = channel
		}
		ev.Level = logparse.NormLevel(ev.Level)
		if ev.Level == "" {
			ev.Level = "info"
		}
		if via != "raw" {
			st.Parsed.Add(1)
		}
		if ev.Fields == nil {
			ev.Fields = map[string]string{}
		}
		ev.Fields["via"] = via
	}()
	if line == "" {
		return store.Event{}, "raw"
	}
	if strings.HasPrefix(line, "{") {
		if evs, err := ParseJSON(strings.NewReader(line)); err == nil && len(evs) == 1 {
			e := evs[0]
			if e.Source == "http" {
				e.Source = channel
			}
			return e, "json"
		}
	}
	body, pri := line, -1
	if m := rePri.FindStringSubmatch(line); m != nil {
		pri = atoi(m[1])
		body = line[len(m[0]):]
	}
	if e, pr, ok := p.Reg.Parse(body, now); ok {
		return withPri(e, pri), pr.ID
	}
	// A device often wraps its own format in a syslog header: <14>Mar 1 10:00:00 host PAYLOAD
	if h := reSyslogH.FindStringSubmatchIndex(body); h != nil {
		payload := body[h[1]:]
		if m := reTag.FindString(payload); m != "" { // "sshd[411]: " / "postgres[88]: "
			payload = payload[len(m):]
		}
		if e, pr, ok := p.Reg.Parse(payload, now); ok {
			if e.Host == "" {
				e.Host = body[h[6]:h[7]]
			}
			if e.Time.IsZero() {
				ts := ""
				if h[2] >= 0 {
					ts = body[h[2]:h[3]]
				} else if h[4] >= 0 {
					ts = body[h[4]:h[5]]
				}
				if t, ok := logparse.ParseTime(ts, "auto", now); ok {
					e.Time = t
				}
			}
			return withPri(e, pri), pr.ID
		}
	}
	var got []store.Event
	res := importer.File("live", strings.NewReader(line), importer.Options{Format: "auto", Year: now.Year()}, func(e store.Event) { got = append(got, e) })
	if len(got) == 1 && len(res) == 1 && res[0].Format != "text" {
		return withPri(got[0], pri), res[0].Format
	}
	e := ParseSyslog(line)
	if e.Fields == nil {
		e.Fields = map[string]string{}
	}
	if strings.HasPrefix(line, "<") && e.Host != "" {
		return e, "syslog"
	}
	e.Source, e.Msg = channel, line
	return e, "raw"
}

func withPri(e store.Event, pri int) store.Event {
	if pri >= 0 && e.Level == "" {
		e.Level = logparse.NormLevel(string(rune('0' + pri&7)))
	}
	return e
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}
