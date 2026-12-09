package intel

import (
	"bufio"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

type cidrEntry struct {
	p   netip.Prefix
	src string
}

// Index holds IOCs from synced feeds for offline matching.
type Index struct {
	mu    sync.RWMutex
	exact map[string]map[string]struct{} // "type|value" -> set of source IDs
	cidrs []cidrEntry
	count map[string]int // source -> IOC count
}

func NewIndex() *Index {
	return &Index{exact: map[string]map[string]struct{}{}, count: map[string]int{}}
}

// Add records an indicator for a source. IP values containing "/" become CIDR entries.
func (x *Index) Add(src, t, v string) {
	v = Normalize(t, v)
	if v == "" {
		return
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	x.add(src, t, v)
}

func (x *Index) add(src, t, v string) {
	if t == TypeIP && strings.Contains(v, "/") {
		if p, err := netip.ParsePrefix(v); err == nil {
			x.cidrs = append(x.cidrs, cidrEntry{p.Masked(), src})
			x.count[src]++
		}
		return
	}
	k := t + "|" + v
	m := x.exact[k]
	if m == nil {
		m = map[string]struct{}{}
		x.exact[k] = m
	}
	if _, dup := m[src]; !dup {
		m[src] = struct{}{}
		x.count[src]++
	}
}

// Drop removes everything contributed by a source (used before reloading a feed).
func (x *Index) Drop(src string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	for k, m := range x.exact {
		delete(m, src)
		if len(m) == 0 {
			delete(x.exact, k)
		}
	}
	kept := x.cidrs[:0]
	for _, c := range x.cidrs {
		if c.src != src {
			kept = append(kept, c)
		}
	}
	x.cidrs = kept
	delete(x.count, src)
}

// Lookup returns the sorted source IDs that list the indicator.
func (x *Index) Lookup(t, v string) []string {
	v = Normalize(t, v)
	x.mu.RLock()
	defer x.mu.RUnlock()
	set := map[string]struct{}{}
	for s := range x.exact[t+"|"+v] {
		set[s] = struct{}{}
	}
	if t == TypeIP {
		if a, err := netip.ParseAddr(v); err == nil {
			for _, c := range x.cidrs {
				if c.p.Contains(a) {
					set[c.src] = struct{}{}
				}
			}
		}
	}
	if t == TypeDomain { // also match parent domains (evil.example.com -> example.com listed)
		parts := strings.Split(v, ".")
		for i := 1; i < len(parts)-1; i++ {
			for s := range x.exact[TypeDomain+"|"+strings.Join(parts[i:], ".")] {
				set[s] = struct{}{}
			}
		}
	}
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// Counts returns per-source IOC counts.
func (x *Index) Counts() map[string]int {
	x.mu.RLock()
	defer x.mu.RUnlock()
	out := make(map[string]int, len(x.count))
	for k, v := range x.count {
		out[k] = v
	}
	return out
}

func (x *Index) Size() int {
	x.mu.RLock()
	defer x.mu.RUnlock()
	return len(x.exact) + len(x.cidrs)
}

// SaveSource persists a feed's normalised IOCs as "type\tvalue" lines.
func SaveSource(dir, id string, iocs []IOC) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp := filepath.Join(dir, id+".tsv.tmp")
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	for _, i := range iocs {
		w.WriteString(i.Type + "\t" + i.Value + "\n")
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	f.Close()
	return os.Rename(tmp, filepath.Join(dir, id+".tsv"))
}

// LoadDir loads every <id>.tsv in dir into the index (replacing existing entries for those IDs).
func (x *Index) LoadDir(dir string) (int, error) {
	files, _ := filepath.Glob(filepath.Join(dir, "*.tsv"))
	n := 0
	for _, fp := range files {
		id := strings.TrimSuffix(filepath.Base(fp), ".tsv")
		f, err := os.Open(fp)
		if err != nil {
			return n, err
		}
		x.Drop(id)
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 4<<20)
		x.mu.Lock()
		for sc.Scan() {
			if t, v, ok := strings.Cut(sc.Text(), "\t"); ok {
				x.add(id, t, v)
				n++
			}
		}
		x.mu.Unlock()
		f.Close()
	}
	return n, nil
}
