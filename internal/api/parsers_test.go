package api

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/3tternp/tracewire/internal/rules"
	"github.com/3tternp/tracewire/internal/store"
)

func parserServer(t *testing.T) (*httptest.Server, *Server) {
	srv := &Server{Store: store.NewMemory(), Engine: rules.New(), BootstrapKey: "k"}
	return httptest.NewServer(srv.Handler()), srv
}

// An unknown proprietary format is onboarded through the build/test/save API and the very next
// raw line is parsed by it, with no restart.
func TestParserOnboardingHotReload(t *testing.T) {
	ts, srv := parserServer(t)
	defer ts.Close()
	line := "1772366400|WARN|DMZ-3|jdoe|203.0.113.9|login rejected: bad token"

	// before: nothing knows this format
	c, b := do(t, "POST", ts.URL+"/api/ingest/raw", "k", line)
	if c != 202 || strings.Contains(b, `"via":{"acme`) {
		t.Fatalf("before: %d %s", c, b)
	}

	_, b = do(t, "POST", ts.URL+"/api/parsers/tokenize", "k", `{"sample":`+jq(line)+`}`)
	var tk struct{ Tokens []struct{ Text, Type string } }
	if err := json.Unmarshal([]byte(b), &tk); err != nil || len(tk.Tokens) < 10 {
		t.Fatalf("tokenize: %s", b)
	}
	// tokens: 0=time 1='|' 2=WARN 3='|' 4=host 5='|' 6=user 7='|' 8=ip 9='|' 10=msg…
	sel := `[{"from":0,"to":0,"name":"time"},{"from":2,"to":2,"name":"level"},{"from":4,"to":4,"name":"host"},` +
		`{"from":6,"to":6,"name":"user"},{"from":8,"to":8,"name":"src_ip"},{"from":10,"to":` + itoa(len(tk.Tokens)-1) + `,"name":"msg"}]`
	c, b = do(t, "POST", ts.URL+"/api/parsers/build", "k", `{"sample":`+jq(line)+`,"selections":`+sel+`}`)
	if c != 200 {
		t.Fatalf("build: %d %s", c, b)
	}
	var bd struct {
		Pattern    string `json:"pattern"`
		TimeFormat string `json:"time_format"`
	}
	json.Unmarshal([]byte(b), &bd)
	if bd.Pattern == "" || bd.TimeFormat != "unix" {
		t.Fatalf("build result: %s", b)
	}
	p := `{"id":"acme-gw","name":"Acme gateway","pattern":` + jq(bd.Pattern) + `,"time_format":` + jq(bd.TimeFormat) + `}`
	c, b = do(t, "POST", ts.URL+"/api/parsers/test", "k", `{"parser":`+p+`,"samples":`+jq(line+"\nnot our format")+`}`)
	if c != 200 || !strings.Contains(b, `"matched":1`) || !strings.Contains(b, `"total":2`) {
		t.Fatalf("test: %d %s", c, b)
	}

	if c, b = do(t, "PUT", ts.URL+"/api/parsers/acme-gw", "k", p); c != 200 {
		t.Fatalf("save: %d %s", c, b)
	}
	c, b = do(t, "POST", ts.URL+"/api/ingest/raw?channel=acme", "k", line)
	if c != 202 || !strings.Contains(b, `"acme-gw":1`) || !strings.Contains(b, `"user":"jdoe"`) || !strings.Contains(b, `"src_ip":"203.0.113.9"`) {
		t.Fatalf("after save: %d %s", c, b)
	}
	if n, _ := srv.Store.Count(context.Background()); n < 2 {
		t.Fatalf("not stored: %d", n)
	}
	_, b = do(t, "GET", ts.URL+"/api/parsers", "k", "")
	if !strings.Contains(b, "acme-gw") || !strings.Contains(b, "linux-auditd") {
		t.Fatalf("list: %s", b)
	}
	_, b = do(t, "GET", ts.URL+"/api/live", "k", "")
	if !strings.Contains(b, `"acme"`) {
		t.Fatalf("live: %s", b)
	}

	// persisted: a fresh reload (as at startup) still knows it
	if err := srv.ReloadParsers(); err != nil {
		t.Fatal(err)
	}
	if ps, _ := srv.loadUserParsers(); len(ps) != 1 {
		t.Fatalf("persist: %d", len(ps))
	}
	if c, _ = do(t, "DELETE", ts.URL+"/api/parsers/acme-gw", "k", ""); c != 200 && c != 204 {
		t.Fatalf("delete: %d", c)
	}
	_, b = do(t, "POST", ts.URL+"/api/ingest/raw", "k", line)
	if strings.Contains(b, `"acme-gw":`) {
		t.Fatalf("still active after delete: %s", b)
	}
}

func TestParserGuards(t *testing.T) {
	ts, _ := parserServer(t)
	defer ts.Close()
	p := `{"id":"linux-auditd","name":"x","pattern":"(?P<msg>.*)"}`
	if c, _ := do(t, "PUT", ts.URL+"/api/parsers/linux-auditd", "k", p); c != 400 && c != 409 {
		t.Fatalf("built-in overwrite: %d", c)
	}
	bad := `{"id":"bad","name":"x","pattern":"(?P<msg>(.*"}`
	if c, _ := do(t, "PUT", ts.URL+"/api/parsers/bad", "k", bad); c != 400 {
		t.Fatalf("bad regex: %d", c)
	}
	if c, _ := do(t, "POST", ts.URL+"/api/ingest/raw", "", "x"); c != 401 {
		t.Fatalf("unauthenticated: %d", c)
	}
}

func jq(s string) string { b, _ := json.Marshal(s); return string(b) }
func itoa(n int) string  { b, _ := json.Marshal(n); return string(b) }
