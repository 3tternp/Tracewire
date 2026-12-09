package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/3tternp/tracewire/internal/rules"
	"github.com/3tternp/tracewire/internal/store"
)

func newServer(t *testing.T) *httptest.Server {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	eng := rules.New()
	_ = eng.SetRules([]*rules.Rule{{ID: "r", Name: "n", Query: "level=crit"}})
	return httptest.NewServer((&Server{Store: st, Engine: eng, Key: "k"}).Handler())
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
