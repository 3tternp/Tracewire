package intel

import (
	"sort"
	"strings"

	"github.com/3tternp/tracewire/internal/store"
)

// Enricher adds IOC and threat-intel match fields to events.
//
// Fields written (only when something is found):
//
//	ioc.ip / ioc.domain / ioc.url / ioc.hash / ioc.email / ioc.cve   comma-separated indicators seen
//	ti.hit      "true" when at least one indicator is listed by a synced feed
//	ti.sources  comma-separated feed IDs that matched
//	ti.iocs     the matching indicators as type:value
//	ti.count    number of matching indicators
type Enricher struct {
	Index   *Index
	MaxIOCs int // cap per event, default 40
}

func (en *Enricher) Enrich(e *store.Event) {
	if en == nil || en.Index == nil {
		return
	}
	var sb strings.Builder
	sb.WriteString(e.Msg)
	keys := make([]string, 0, len(e.Fields))
	for k := range e.Fields {
		if !strings.HasPrefix(k, "ti.") && !strings.HasPrefix(k, "ioc.") {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		sb.WriteByte(' ')
		sb.WriteString(e.Fields[k])
	}
	iocs := ExtractIOCs(sb.String())
	max := en.MaxIOCs
	if max <= 0 {
		max = 40
	}
	if len(iocs) > max {
		iocs = iocs[:max]
	}
	if len(iocs) == 0 {
		return
	}
	if e.Fields == nil {
		e.Fields = map[string]string{}
	}
	by := map[string][]string{}
	srcSet := map[string]bool{}
	var hits []string
	for _, i := range iocs {
		by[i.Type] = append(by[i.Type], i.Value)
		if i.Type == TypeIP && !PublicIP(i.Value) {
			continue
		}
		if m := en.Index.Lookup(i.Type, i.Value); len(m) > 0 {
			hits = append(hits, i.Type+":"+i.Value)
			for _, s := range m {
				srcSet[s] = true
			}
		}
	}
	for t, v := range by {
		e.Fields["ioc."+t] = strings.Join(v, ",")
	}
	if len(hits) > 0 {
		srcs := make([]string, 0, len(srcSet))
		for s := range srcSet {
			srcs = append(srcs, s)
		}
		sort.Strings(srcs)
		e.Fields["ti.hit"] = "true"
		e.Fields["ti.sources"] = strings.Join(srcs, ",")
		e.Fields["ti.iocs"] = strings.Join(hits, ",")
		e.Fields["ti.count"] = itoa(len(hits))
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
