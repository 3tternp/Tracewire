// Package intel is Tracewire's threat-intelligence layer: a catalogue of open
// OSINT sources, an offline IOC index built from downloadable feeds, and
// enrichment of events with matches.
package intel

import (
	_ "embed"
	"encoding/json"
	"net/url"
	"os"
	"sort"
	"strings"
)

//go:embed catalog.json
var catalogJSON []byte

// Source kinds.
const (
	KindFeed  = "feed"  // bulk list downloaded by `intel sync` and matched offline
	KindAPI   = "api"   // live lookup executed on demand (keyless, or key from env)
	KindPivot = "pivot" // analyst link-out to a web UI, never fetched by Tracewire
)

type Auth struct {
	Env    string `json:"env"`
	Header string `json:"header,omitempty"`
	Prefix string `json:"prefix,omitempty"`
}

type Source struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Kind     string   `json:"kind"`
	Category string   `json:"category"`
	IOCs     []string `json:"iocs"`
	URL      string   `json:"url"`
	Format   string   `json:"format,omitempty"`
	Auth     *Auth    `json:"auth,omitempty"`
	Note     string   `json:"note,omitempty"`
}

// KeyRequired reports whether an API source needs a key that is currently set in the environment.
func (s Source) KeyRequired() bool { return s.Auth != nil }

// KeyAvailable is true when no key is needed or the env var is set.
func (s Source) KeyAvailable() bool {
	return s.Auth == nil || os.Getenv(s.Auth.Env) != ""
}

func (s Source) Handles(t string) bool {
	for _, x := range s.IOCs {
		if x == t {
			return true
		}
	}
	return false
}

// Catalog is the loaded set of sources.
type Catalog struct {
	Sources []Source
	byID    map[string]int
}

// LoadCatalog parses the embedded catalogue.
func LoadCatalog() (*Catalog, error) { return ParseCatalog(catalogJSON) }

func ParseCatalog(b []byte) (*Catalog, error) {
	var src []Source
	if err := json.Unmarshal(b, &src); err != nil {
		return nil, err
	}
	c := &Catalog{Sources: src, byID: map[string]int{}}
	for i, s := range src {
		c.byID[s.ID] = i
	}
	return c, nil
}

func (c *Catalog) Get(id string) (Source, bool) {
	i, ok := c.byID[id]
	if !ok {
		return Source{}, false
	}
	return c.Sources[i], true
}

// Filter returns sources matching kind (""=any), ioc type (""=any) and a free-text query.
func (c *Catalog) Filter(kind, ioc, q string) []Source {
	q = strings.ToLower(q)
	var out []Source
	for _, s := range c.Sources {
		if kind != "" && s.Kind != kind {
			continue
		}
		if ioc != "" && !s.Handles(ioc) {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(s.ID+" "+s.Name+" "+s.Category), q) {
			continue
		}
		out = append(out, s)
	}
	return out
}

// Summary counts sources by kind and category.
type Summary struct {
	Total      int            `json:"total"`
	ByKind     map[string]int `json:"by_kind"`
	ByCategory map[string]int `json:"by_category"`
	ByIOC      map[string]int `json:"by_ioc"`
}

func (c *Catalog) Summary() Summary {
	s := Summary{Total: len(c.Sources), ByKind: map[string]int{}, ByCategory: map[string]int{}, ByIOC: map[string]int{}}
	for _, x := range c.Sources {
		s.ByKind[x.Kind]++
		s.ByCategory[x.Category]++
		for _, t := range x.IOCs {
			s.ByIOC[t]++
		}
	}
	return s
}

// Categories returns sorted category names.
func (s Summary) Categories() []string {
	out := make([]string, 0, len(s.ByCategory))
	for k := range s.ByCategory {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Expand fills the {ioc}, {ioc_enc} and {ioc_ptr} placeholders and $ENV references.
func Expand(tmpl, ioc string) string {
	r := strings.NewReplacer("{ioc}", ioc, "{ioc_enc}", url.QueryEscape(ioc), "{ioc_ptr}", ptrName(ioc))
	out := r.Replace(tmpl)
	for _, part := range strings.FieldsFunc(out, func(r rune) bool { return !(r == '$' || r == '_' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') }) {
		if strings.HasPrefix(part, "$") && len(part) > 1 {
			out = strings.ReplaceAll(out, part, os.Getenv(part[1:]))
		}
	}
	return out
}

// ptrName turns 1.2.3.4 into 4.3.2.1.in-addr.arpa for reverse DNS lookups.
func ptrName(ip string) string {
	p := strings.Split(ip, ".")
	if len(p) != 4 {
		return ip
	}
	return p[3] + "." + p[2] + "." + p[1] + "." + p[0] + ".in-addr.arpa"
}

func getenv(k string) string { return os.Getenv(k) }
