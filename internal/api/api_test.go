package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/3tternp/tracewire/internal/auth"
	"github.com/3tternp/tracewire/internal/auth/authtest"
	"github.com/3tternp/tracewire/internal/intel"
	"github.com/3tternp/tracewire/internal/rules"
	"github.com/3tternp/tracewire/internal/store"
)

func newServer(t *testing.T) *httptest.Server {
	eng := rules.New()
	_ = eng.SetRules([]*rules.Rule{{ID: "r", Name: "n", Query: "level=crit"}})
	return httptest.NewServer((&Server{Store: store.NewMemory(), Engine: eng, BootstrapKey: "k"}).Handler())
}

func do(t *testing.T, method, url, key, body string) (int, string) {
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	if key != "" {
		req.Header.Set("X-API-Key", key)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func TestAuthIngestSearchAlert(t *testing.T) {
	ts := newServer(t)
	defer ts.Close()
	if c, _ := do(t, "GET", ts.URL+"/api/alerts", "", ""); c != 401 {
		t.Fatalf("no key: %d", c)
	}
	c, b := do(t, "POST", ts.URL+"/api/ingest", "k", `{"msg":"boom","level":"crit","host":"h1"}`+"\n"+`{"msg":"fine","host":"h2"}`)
	if c != 202 || !strings.Contains(b, `"alerts":1`) {
		t.Fatalf("ingest: %d %s", c, b)
	}
	_, b = do(t, "GET", ts.URL+"/api/search?q=host%3Dh1", "k", "")
	if !strings.Contains(b, `"count":1`) {
		t.Fatalf("search: %s", b)
	}
	if c, _ = do(t, "GET", ts.URL+"/api/search?q=a%3D1+AND", "k", ""); c != 400 {
		t.Fatalf("bad query: %d", c)
	}
	_, b = do(t, "GET", ts.URL+"/api/alerts", "k", "")
	if !strings.Contains(b, "A-00001") {
		t.Fatalf("alerts: %s", b)
	}
	if c, _ = do(t, "POST", ts.URL+"/api/alerts/A-00001/status", "k", `{"status":"closed"}`); c != 200 {
		t.Fatalf("status: %d", c)
	}
}

func newIntelServer(t *testing.T) (*httptest.Server, *Server) {
	st := store.NewMemory()
	eng := rules.New()
	if err := eng.LoadDir("../../rules.d"); err != nil {
		t.Fatal(err)
	}
	cat, _ := intel.LoadCatalog()
	idx := intel.NewIndex()
	idx.Add("test-feed", intel.TypeIP, "203.0.113.50")
	srv := &Server{Store: st, Engine: eng, Catalog: cat, Index: idx, Syncer: &intel.Syncer{Dir: t.TempDir(), Index: idx}}
	return httptest.NewServer(srv.Handler()), srv
}

func TestImportMultipartEnrichDetect(t *testing.T) {
	ts, srv := newIntelServer(t)
	defer ts.Close()
	auth := "Mar  1 10:00:%02d web-1 sshd[1]: Failed login for root from 203.0.113.50 port 22\n"
	var logs strings.Builder
	for i := 0; i < 5; i++ {
		logs.WriteString(fmt.Sprintf(auth, i))
	}
	logs.WriteString("Mar  1 09:00:00 web-1 cron[2]: harmless job\n") // older line after newer ones
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, _ := mw.CreateFormFile("file", "auth.log")
	fw.Write([]byte(logs.String()))
	fw2, _ := mw.CreateFormFile("file", "access.log")
	fw2.Write([]byte(`198.51.100.1 - - [01/Mar/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "x"` + "\n"))
	mw.Close()
	req, _ := http.NewRequest("POST", ts.URL+"/api/import?year=2026", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 || !strings.Contains(string(b), `"events":7`) || !strings.Contains(string(b), `"format":"syslog"`) || !strings.Contains(string(b), `"format":"apache"`) {
		t.Fatalf("import: %d %s", res.StatusCode, b)
	}
	all, _ := srv.Store.Search(context.Background(), store.Filter{Limit: 100})
	if len(all) != 7 {
		t.Fatalf("stored %d", len(all))
	}
	first := all[0]
	if first.Time.Hour() != 10 || first.Time.Second() != 4 {
		t.Errorf("newest event not newest: %v", first.Time)
	}
	hit := 0
	for _, e := range all {
		if e.Fields["ti.hit"] == "true" && e.Fields["ti.sources"] == "test-feed" {
			hit++
		}
	}
	if hit != 5 {
		t.Errorf("ti-enriched events: %d", hit)
	}
	_, ab := do(t, "GET", ts.URL+"/api/alerts", "", "")
	if !strings.Contains(ab, "ti-feed-hit-burst") || !strings.Contains(ab, "ti-feed-hit") {
		t.Errorf("alerts: %s", ab)
	}
	_, sb := do(t, "GET", ts.URL+"/api/search?q="+url.QueryEscape("ti.hit=true AND ti.sources=test-feed"), "", "")
	if !strings.Contains(sb, `"count":5`) {
		t.Errorf("search on ti fields: %s", sb)
	}
	// no-detect imports store without alerting
	before := srv.Engine.AlertCount()
	c, _ := do(t, "POST", ts.URL+"/api/import?format=text&detect=false&filename=x.txt", "", "hit 203.0.113.50\nhit 203.0.113.50\nhit 203.0.113.50\n")
	if c != 200 || srv.Engine.AlertCount() != before {
		t.Errorf("detect=false raised alerts (%d -> %d)", before, srv.Engine.AlertCount())
	}
}

func TestIntelEndpoints(t *testing.T) {
	ts, _ := newIntelServer(t)
	defer ts.Close()
	_, b := do(t, "GET", ts.URL+"/api/intel/sources?kind=feed", "", "")
	var out struct {
		Summary intel.Summary
		Count   int
	}
	if err := json.Unmarshal([]byte(b), &out); err != nil || out.Summary.Total < 250 || out.Count != out.Summary.ByKind["feed"] {
		t.Fatalf("sources: %v %s", err, b[:min(200, len(b))])
	}
	_, b = do(t, "GET", ts.URL+"/api/intel/lookup?ioc=203.0.113.50", "", "")
	if !strings.Contains(b, `"hits":["test-feed"]`) || !strings.Contains(b, "virustotal.com/gui/ip-address/203.0.113.50") {
		t.Errorf("lookup: %s", b[:min(300, len(b))])
	}
	if c, _ := do(t, "GET", ts.URL+"/api/intel/lookup?ioc=%3F%3F", "", ""); c != 400 {
		t.Errorf("bad ioc: %d", c)
	}
	if c, _ := do(t, "GET", ts.URL+"/api/intel/sync", "", ""); c != 200 {
		t.Errorf("sync status: %d", c)
	}
}

// ---- Keycloak (OIDC) auth and role enforcement ----

func newOIDCServer(t *testing.T) (*httptest.Server, *authtest.Issuer) {
	is := authtest.New(t, "tracewire")
	o, err := auth.New(auth.Config{Issuer: is.Issuer(), ClientID: "tracewire"})
	if err != nil {
		t.Fatal(err)
	}
	eng := rules.New()
	_ = eng.SetRules([]*rules.Rule{{ID: "r", Name: "n", Query: "level=crit"}})
	ts := httptest.NewServer((&Server{Store: store.NewMemory(), Engine: eng, OIDC: o, UIClientID: "tracewire", BootstrapKey: "boot"}).Handler())
	t.Cleanup(ts.Close)
	return ts, is
}

func bearer(t *testing.T, method, url, tok, body string) (int, string) {
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func TestOIDCRoles(t *testing.T) {
	ts, is := newOIDCServer(t)
	viewer := is.Token(is.Defaults("vera", "tracewire-viewer"))
	analyst := is.Token(is.Defaults("ana", "tracewire-analyst"))
	admin := is.Token(is.Defaults("adam", "tracewire-admin"))
	norole := is.Token(is.Defaults("nobody", "offline_access"))

	if c, b := do(t, "GET", ts.URL+"/api/config", "", ""); c != 200 || !strings.Contains(b, `"oidc"`) || !strings.Contains(b, `"client_id":"tracewire"`) {
		t.Fatalf("config: %d %s", c, b)
	}
	if c, _ := do(t, "GET", ts.URL+"/api/search?q=a%3Db", "", ""); c != 401 {
		t.Fatalf("anonymous: %d", c)
	}
	if c, _ := bearer(t, "GET", ts.URL+"/api/search?q=a%3Db", norole, ""); c != 403 {
		t.Fatalf("no tracewire role should be 403, got %d", c)
	}
	if c, _ := bearer(t, "GET", ts.URL+"/api/search?q=a%3Db", "garbage", ""); c != 401 {
		t.Fatalf("garbage token: %d", c)
	}
	// viewer: read yes, write/ingest/admin no
	if c, _ := bearer(t, "GET", ts.URL+"/api/search?q=a%3Db", viewer, ""); c != 200 {
		t.Fatalf("viewer read: %d", c)
	}
	if c, _ := bearer(t, "POST", ts.URL+"/api/ingest", viewer, `{"msg":"x"}`); c != 403 {
		t.Fatalf("viewer ingest: %d", c)
	}
	if c, _ := bearer(t, "POST", ts.URL+"/api/alerts/A-1/status", viewer, `{"status":"ack"}`); c != 403 {
		t.Fatalf("viewer write: %d", c)
	}
	// analyst: ingest + write yes, admin no
	if c, _ := bearer(t, "POST", ts.URL+"/api/ingest", analyst, `{"msg":"boom","level":"crit"}`); c != 202 {
		t.Fatalf("analyst ingest: %d", c)
	}
	if c, _ := bearer(t, "PUT", ts.URL+"/api/rules/x", analyst, `{"name":"n","query":"a=b"}`); c != 403 {
		t.Fatalf("analyst rule edit: %d", c)
	}
	if c, _ := bearer(t, "POST", ts.URL+"/api/intel/sync", analyst, `{}`); c != 403 {
		t.Fatalf("analyst sync: %d", c)
	}
	// admin: rule edit validated
	if c, b := bearer(t, "PUT", ts.URL+"/api/rules/x", admin, `{"name":"n","query":"a=b AND"}`); c != 400 {
		t.Fatalf("invalid rule accepted: %d %s", c, b)
	}
	if c, b := bearer(t, "PUT", ts.URL+"/api/rules/x", admin, `{"name":"n","severity":"high","query":"a=b"}`); c != 200 {
		t.Fatalf("admin rule: %d %s", c, b)
	}
	if c, _ := bearer(t, "DELETE", ts.URL+"/api/rules/x", admin, ""); c != 200 {
		t.Fatalf("rule delete: %d", c)
	}
	// platform-backed admin endpoints say so when there is no platform DB
	if c, _ := bearer(t, "GET", ts.URL+"/api/keys", admin, ""); c != 501 {
		t.Fatalf("keys without platform: %d", c)
	}
	// /api/me
	if _, b := bearer(t, "GET", ts.URL+"/api/me", analyst, ""); !strings.Contains(b, `"role":"analyst"`) {
		t.Fatalf("me: %s", b)
	}
	// bootstrap key is admin; ingest-only role cannot read
	if c, _ := do(t, "GET", ts.URL+"/api/keys", "boot", ""); c != 501 {
		t.Fatalf("bootstrap admin reaches admin routes: %d", c)
	}
	if c, _ := do(t, "GET", ts.URL+"/api/search?q=a%3Db", "wrong", ""); c != 401 {
		t.Fatalf("wrong key: %d", c)
	}
	// token for another client is rejected
	other := is.Defaults("eve", "tracewire-admin")
	other["azp"] = "some-other-client"
	if c, _ := bearer(t, "GET", ts.URL+"/api/search?q=a%3Db", is.Token(other), ""); c != 401 {
		t.Fatalf("foreign client token: %d", c)
	}
}

func TestOpenModeWhenNothingConfigured(t *testing.T) {
	ts := httptest.NewServer((&Server{Store: store.NewMemory(), Engine: rules.New()}).Handler())
	defer ts.Close()
	if c, _ := do(t, "GET", ts.URL+"/api/search?q=a%3Db", "", ""); c != 200 {
		t.Fatalf("open mode: %d", c)
	}
	if c, b := do(t, "GET", ts.URL+"/api/config", "", ""); c != 200 || !strings.Contains(b, `"open"`) {
		t.Fatalf("config: %s", b)
	}
}
