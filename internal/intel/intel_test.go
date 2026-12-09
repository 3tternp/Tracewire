package intel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/3tternp/tracewire/internal/store"
)

func TestCatalogIntegrity(t *testing.T) {
	c, err := LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	sum := c.Summary()
	if sum.Total < 250 {
		t.Fatalf("catalogue has %d sources, want >= 250", sum.Total)
	}
	seen := map[string]bool{}
	for _, s := range c.Sources {
		if seen[s.ID] {
			t.Errorf("duplicate id %s", s.ID)
		}
		seen[s.ID] = true
		if !strings.HasPrefix(s.URL, "http") || s.Name == "" || len(s.IOCs) == 0 {
			t.Errorf("%s: malformed", s.ID)
		}
		switch s.Kind {
		case KindFeed:
			if s.Format == "" {
				t.Errorf("%s: feed without format", s.ID)
			}
		case KindPivot:
			if !strings.Contains(s.URL, "{ioc") && !strings.HasSuffix(s.URL, "/") {
				// landing-page pivots are allowed only when they end in a bare path
				t.Logf("pivot %s has no placeholder", s.ID)
			}
		case KindAPI:
		default:
			t.Errorf("%s: bad kind %q", s.ID, s.Kind)
		}
	}
	for _, k := range []string{KindFeed, KindAPI, KindPivot} {
		if sum.ByKind[k] == 0 {
			t.Errorf("no %s sources", k)
		}
	}
	for _, ty := range []string{TypeIP, TypeDomain, TypeURL, TypeHash, TypeEmail, TypeCVE} {
		if sum.ByIOC[ty] == 0 {
			t.Errorf("no sources for %s", ty)
		}
	}
}

func TestExtractIOCs(t *testing.T) {
	text := `Failed login from 203.0.113.7 and 10.0.0.1 for bob@example.com; fetched https://evil.example.org/a.exe?x=1 (see evil.example.org),
	sha256 ` + strings.Repeat("ab", 32) + ` md5 ` + strings.Repeat("cd", 16) + ` exploited CVE-2024-3094 in config.json and C:\win\x.dll`
	got := map[string]bool{}
	for _, i := range ExtractIOCs(text) {
		got[i.Type+":"+i.Value] = true
	}
	for _, w := range []string{"ip:203.0.113.7", "ip:10.0.0.1", "email:bob@example.com", "url:https://evil.example.org/a.exe?x=1", "domain:evil.example.org", "hash:" + strings.Repeat("ab", 32), "hash:" + strings.Repeat("cd", 16), "cve:CVE-2024-3094"} {
		if !got[w] {
			t.Errorf("missing %s (got %v)", w, got)
		}
	}
	for _, bad := range []string{"domain:config.json", "domain:x.dll", "domain:example.com"} {
		if got[bad] {
			t.Errorf("false positive %s", bad)
		}
	}
	if PublicIP("10.0.0.1") || PublicIP("127.0.0.1") || !PublicIP("8.8.8.8") {
		t.Error("PublicIP wrong")
	}
}

func TestTypeOf(t *testing.T) {
	for in, want := range map[string]string{"8.8.8.8": TypeIP, "2001:db8::1": TypeIP, "example.com": TypeDomain, "https://a.b/c": TypeURL, "a@b.co": TypeEmail, "cve-2021-44228": TypeCVE, strings.Repeat("a", 40): TypeHash, "not an ioc": ""} {
		if got := TypeOf(in); got != want {
			t.Errorf("TypeOf(%q)=%q want %q", in, got, want)
		}
	}
}

func parse(t *testing.T, format, typ, body string) []IOC {
	t.Helper()
	out, err := ParseFeed(Source{ID: "x", IOCs: strings.Split(typ, ","), Format: format}, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestParseFeedFormats(t *testing.T) {
	if got := parse(t, "lines", "ip", "# c\n1.2.3.4\n5.6.7.8:443\nnope\n1.2.3.4\n"); len(got) != 2 || got[1].Value != "5.6.7.8" {
		t.Errorf("lines: %+v", got)
	}
	if got := parse(t, "csv:1", "domain", "# h\n\"1\",\"bad.example.net\",x\n\"2\",\"worse.example.net\",y\n"); len(got) != 2 || got[0].Value != "bad.example.net" {
		t.Errorf("csv: %+v", got)
	}
	if got := parse(t, "csv:2:|", "ip", "AS1 | name | 9.9.9.9 | 2026\nAS2 | n | 8.8.8.8 | 2026\n"); len(got) != 2 {
		t.Errorf("pipe csv: %+v", got)
	}
	if got := parse(t, "cidr", "ip", "1.2.3.0/24 ; SBL1\n{\"cidr\":\"4.4.0.0/16\"}\n5.5.5.5\n1.1.1.0\t1.1.1.255\t24\t3\n"); len(got) != 4 || got[0].Value != "1.2.3.0/24" || got[3].Value != "1.1.1.0/24" {
		t.Errorf("cidr: %+v", got)
	}
	if got := parse(t, "hosts", "domain", "127.0.0.1 localhost\n0.0.0.0 ads.example.net\n0.0.0.0 t.example.net # c\n"); len(got) != 2 {
		t.Errorf("hosts: %+v", got)
	}
	if got := parse(t, "scan", "ip,domain,hash", `1,"2026","9.9.9.9:80","evil.example.org","`+strings.Repeat("ab", 16)+`"`); len(got) != 3 {
		t.Errorf("scan: %+v", got)
	}
}

func TestIndexLookup(t *testing.T) {
	x := NewIndex()
	x.Add("a", TypeIP, "203.0.113.0/24")
	x.Add("b", TypeIP, "203.0.113.9")
	x.Add("c", TypeDomain, "evil.example")
	x.Add("c", TypeHash, strings.ToUpper(strings.Repeat("ab", 16)))
	if got := x.Lookup(TypeIP, "203.0.113.9"); len(got) != 2 {
		t.Errorf("cidr+exact: %v", got)
	}
	if len(x.Lookup(TypeIP, "203.0.114.9")) != 0 {
		t.Error("false cidr match")
	}
	if len(x.Lookup(TypeDomain, "login.evil.example")) != 1 {
		t.Error("subdomain should match parent")
	}
	if len(x.Lookup(TypeHash, strings.Repeat("ab", 16))) != 1 {
		t.Error("hash case-insensitive")
	}
	x.Drop("c")
	if len(x.Lookup(TypeDomain, "evil.example")) != 0 {
		t.Error("drop failed")
	}
}

func TestSyncPersistReloadEnrich(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bad" {
			http.Error(w, "nope", 500)
			return
		}
		w.Write([]byte("# feed\n198.51.100.23\n198.51.100.24\n"))
	}))
	defer ts.Close()
	dir := t.TempDir()
	x := NewIndex()
	sy := &Syncer{Dir: dir, Index: x}
	res := sy.Sync(context.Background(), []Source{
		{ID: "good", Kind: KindFeed, IOCs: []string{TypeIP}, URL: ts.URL + "/good", Format: "lines"},
		{ID: "bad", Kind: KindFeed, IOCs: []string{TypeIP}, URL: ts.URL + "/bad", Format: "lines"},
	})
	if !res[0].OK || res[0].IOCs != 2 || res[1].OK || res[1].Error == "" {
		t.Fatalf("sync results: %+v", res)
	}
	x2 := NewIndex() // simulate restart
	if n, _ := x2.LoadDir(dir); n != 2 {
		t.Fatalf("reload loaded %d", n)
	}
	en := &Enricher{Index: x2}
	e := &store.Event{Msg: "conn to 198.51.100.23 and 192.168.1.5", Fields: map[string]string{"note": "see evil.example.org"}}
	en.Enrich(e)
	if e.Fields["ti.hit"] != "true" || e.Fields["ti.sources"] != "good" || e.Fields["ti.count"] != "1" || !strings.Contains(e.Fields["ioc.ip"], "192.168.1.5") {
		t.Errorf("enrich: %+v", e.Fields)
	}
	clean := &store.Event{Msg: "nothing here 192.168.1.5"}
	en.Enrich(clean)
	if clean.Fields["ti.hit"] != "" {
		t.Error("private IP must not match feeds")
	}
}

func TestResolveAndRunAPIs(t *testing.T) {
	c, _ := LoadCatalog()
	l := Resolve(c, nil, "8.8.8.8")
	if l.Type != TypeIP || len(l.Pivots) < 40 || len(l.APIs) < 10 {
		t.Fatalf("resolve ip: pivots=%d apis=%d", len(l.Pivots), len(l.APIs))
	}
	for _, p := range l.Pivots {
		if strings.Contains(p.URL, "{ioc") {
			t.Errorf("unexpanded placeholder: %s", p.URL)
		}
	}
	if len(Resolve(c, nil, "CVE-2024-3094").Pivots) < 15 {
		t.Error("cve pivots missing")
	}
	if Resolve(c, nil, "???").Type != "" {
		t.Error("garbage classified")
	}
	if got := Expand("https://x/{ioc_ptr}?k=$TW_TEST_KEY", "1.2.3.4"); got != "https://x/4.3.2.1.in-addr.arpa?k=" {
		t.Errorf("expand: %s", got)
	}
	t.Setenv("TW_TEST_KEY", "sekret")
	if got := Expand("https://x/?k=$TW_TEST_KEY", "a"); got != "https://x/?k=sekret" {
		t.Errorf("env expand: %s", got)
	}

	// API runner against a stub transport: keyless sources run, keyed ones are skipped without a key.
	var hits []string
	stub := &http.Client{Transport: rt(func(r *http.Request) *http.Response {
		hits = append(hits, r.URL.Host)
		return &http.Response{StatusCode: 200, Body: nopCloser{strings.NewReader(`{"ok":true}`)}, Header: http.Header{}}
	})}
	res := RunAPIs(context.Background(), c, stub, "8.8.8.8", nil)
	if len(res) == 0 {
		t.Fatal("no api results")
	}
	for _, r := range res {
		s, _ := c.Get(r.ID)
		if s.KeyRequired() {
			t.Errorf("keyed source %s ran without key", r.ID)
		}
		if r.Status != 200 || r.Body != `{"ok":true}` {
			t.Errorf("%s: %+v", r.ID, r)
		}
	}
	t.Setenv("VT_API_KEY", "k")
	res = RunAPIs(context.Background(), c, stub, "8.8.8.8", []string{"virustotal-ip"})
	if len(res) != 1 || res[0].ID != "virustotal-ip" {
		t.Errorf("keyed run: %+v", res)
	}
}

type rt func(*http.Request) *http.Response

func (f rt) RoundTrip(r *http.Request) (*http.Response, error) { return f(r), nil }

type nopCloser struct{ *strings.Reader }

func (nopCloser) Close() error { return nil }
