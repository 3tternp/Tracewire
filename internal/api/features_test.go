package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/3tternp/tracewire/internal/auth"
	"github.com/3tternp/tracewire/internal/auth/authtest"
	"github.com/3tternp/tracewire/internal/kql"
	"github.com/3tternp/tracewire/internal/platform"
	"github.com/3tternp/tracewire/internal/rules"
	"github.com/3tternp/tracewire/internal/store"
)

type fakeDocs struct {
	mu sync.Mutex
	m  map[string]platform.Doc
}

func (f *fakeDocs) PutDoc(d platform.Doc) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.m == nil {
		f.m = map[string]platform.Doc{}
	}
	d.UpdatedAt = time.Now()
	f.m[d.Kind+"/"+d.ID] = d
	return nil
}
func (f *fakeDocs) DeleteDoc(kind, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.m, kind+"/"+id)
	return nil
}
func (f *fakeDocs) ListDocs(kind string) ([]platform.Doc, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []platform.Doc{}
	for _, d := range f.m {
		if d.Kind == kind {
			out = append(out, d)
		}
	}
	return out, nil
}
func (f *fakeDocs) GetDoc(kind, id string) (platform.Doc, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.m[kind+"/"+id]
	return d, ok, nil
}

type feat struct {
	ts                               *httptest.Server
	admin, analyst, analyst2, viewer string
}

func newFeat(t *testing.T) *feat {
	is := authtest.New(t, "tracewire")
	o, err := auth.New(auth.Config{Issuer: is.Issuer(), ClientID: "tracewire"})
	if err != nil {
		t.Fatal(err)
	}
	st := store.NewMemory()
	now := time.Now()
	st.AppendBatch([]store.Event{
		{Time: now.Add(-20 * time.Minute), Source: "syslog", Host: "web-1", Level: "error", Msg: "Failed login for root", Fields: map[string]string{"src_ip": "1.2.3.4"}},
		{Time: now.Add(-10 * time.Minute), Source: "syslog", Host: "web-1", Level: "error", Msg: "Failed login for admin", Fields: map[string]string{"src_ip": "1.2.3.4"}},
		{Time: now.Add(-5 * time.Minute), Source: "access", Host: "web-2", Level: "info", Msg: "GET / 200", Fields: map[string]string{"status": "200", "src_ip": "9.9.9.9"}},
	})
	srv := &Server{Store: st, Engine: rules.New(), OIDC: o, UIClientID: "tracewire", Docs: &fakeDocs{}}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	tok := func(sub, role string) string { return is.Token(is.Defaults(sub, "tracewire-"+role)) }
	return &feat{ts, tok("adam", "admin"), tok("ana", "analyst"), tok("ann", "analyst"), tok("vera", "viewer")}
}

func (f *feat) call(t *testing.T, method, path, tok, body string) (int, string) {
	return bearer(t, method, f.ts.URL+path, tok, body)
}

func TestExplorer(t *testing.T) {
	f := newFeat(t)
	c, b := f.call(t, "GET", "/api/explore/histogram?since_min=60", f.viewer, "")
	if c != 200 {
		t.Fatalf("histogram %d %s", c, b)
	}
	var h struct {
		Sec     int `json:"bucket_sec"`
		Buckets []struct{ N int64 }
	}
	json.Unmarshal([]byte(b), &h)
	total := int64(0)
	for _, x := range h.Buckets {
		total += x.N
	}
	if total != 3 || h.Sec != 60 || len(h.Buckets) < 59 {
		t.Fatalf("histogram: sec=%d buckets=%d total=%d", h.Sec, len(h.Buckets), total)
	}
	_, b = f.call(t, "GET", "/api/explore/facets?fields=host,src_ip&q=level%3Derror", f.viewer, "")
	if !strings.Contains(b, `"web-1"`) || strings.Contains(b, `"web-2"`) || !strings.Contains(b, `"count":2`) {
		t.Fatalf("facets: %s", b)
	}
	_, b = f.call(t, "GET", "/api/explore/fields", f.viewer, "")
	if !strings.Contains(b, "src_ip") {
		t.Fatalf("fields: %s", b)
	}
	if c, _ := f.call(t, "GET", "/api/explore/facets?q=a%3D1+AND", f.viewer, ""); c != 400 {
		t.Fatalf("bad query: %d", c)
	}
	if c, _ := f.call(t, "GET", "/api/explore/facets?fields="+strings.Repeat("a,", 13), f.viewer, ""); c != 400 {
		t.Fatalf("too many fields: %d", c)
	}
	if c, _ := do(t, "GET", f.ts.URL+"/api/explore/fields", "", ""); c != 401 {
		t.Fatalf("anonymous: %d", c)
	}
}

func TestKQLEndpointAndSamples(t *testing.T) {
	f := newFeat(t)
	c, b := f.call(t, "POST", "/api/kql/run", f.viewer, `{"query":"events | where msg contains \"failed\" | summarize count() by src_ip"}`)
	if c != 200 || !strings.Contains(b, `"count_":"2"`) || !strings.Contains(b, `"mode":"aggregate"`) {
		t.Fatalf("run: %d %s", c, b)
	}
	if c, b := f.call(t, "POST", "/api/kql/run", f.viewer, `{"query":"events | frobnicate"}`); c != 400 || !strings.Contains(b, "unknown stage") {
		t.Fatalf("bad kql: %d %s", c, b)
	}
	// every shipped sample and dashboard widget must parse
	for _, s := range kqlSamples {
		if _, err := kql.Parse(s.Query, time.Now()); err != nil {
			t.Errorf("sample %q: %v", s.Name, err)
		}
	}
	for _, d := range dashboardTemplates {
		for _, w := range d.Widgets {
			if _, err := kql.Parse(w.Query, time.Now()); err != nil {
				t.Errorf("template %q widget %q: %v", d.Name, w.Title, err)
			}
		}
	}
}

func TestSavedQueriesOwnershipAndSharing(t *testing.T) {
	f := newFeat(t)
	c, b := f.call(t, "POST", "/api/kql/queries", f.analyst, `{"name":"mine","query":"events | count","category":"x"}`)
	if c != 200 {
		t.Fatalf("create: %d %s", c, b)
	}
	var made struct{ ID string }
	json.Unmarshal([]byte(b), &made)
	if c, _ := f.call(t, "POST", "/api/kql/queries", f.viewer, `{"name":"n","query":"events"}`); c != 403 {
		t.Fatalf("viewer create: %d", c)
	}
	if c, _ := f.call(t, "POST", "/api/kql/queries", f.analyst, `{"name":"bad","query":"events | nope"}`); c != 400 {
		t.Fatalf("invalid kql saved: %d", c)
	}
	// private to the owner until shared; admins see everything
	if _, b := f.call(t, "GET", "/api/kql/queries", f.analyst2, ""); strings.Contains(b, "mine") {
		t.Fatalf("private query leaked: %s", b)
	}
	if _, b := f.call(t, "GET", "/api/kql/queries", f.admin, ""); !strings.Contains(b, "mine") {
		t.Fatalf("admin should see it: %s", b)
	}
	if c, _ := f.call(t, "GET", "/api/kql/queries/"+made.ID, f.analyst2, ""); c != 404 {
		t.Fatalf("private get: %d", c)
	}
	f.call(t, "PUT", "/api/kql/queries/"+made.ID, f.analyst, `{"name":"mine","query":"events | count","shared":true}`)
	if _, b := f.call(t, "GET", "/api/kql/queries", f.viewer, ""); !strings.Contains(b, "mine") {
		t.Fatalf("shared query invisible: %s", b)
	}
	if c, _ := f.call(t, "PUT", "/api/kql/queries/"+made.ID, f.analyst2, `{"name":"hijack","query":"events"}`); c != 403 {
		t.Fatalf("non-owner edit: %d", c)
	}
	if c, _ := f.call(t, "DELETE", "/api/kql/queries/"+made.ID, f.analyst2, ""); c != 403 {
		t.Fatalf("non-owner delete: %d", c)
	}
	if c, _ := f.call(t, "DELETE", "/api/kql/queries/"+made.ID, f.admin, ""); c != 200 {
		t.Fatalf("admin delete: %d", c)
	}
}

func TestDashboards(t *testing.T) {
	f := newFeat(t)
	if _, b := f.call(t, "GET", "/api/dashboard-templates", f.viewer, ""); !strings.Contains(b, "security-overview") {
		t.Fatalf("templates: %s", b)
	}
	good := `{"name":"D","shared":true,"widgets":[{"title":"t","type":"stat","query":"events | count"}]}`
	c, b := f.call(t, "POST", "/api/dashboards", f.analyst, good)
	if c != 200 || !strings.Contains(b, `"id":"`) {
		t.Fatalf("create: %d %s", c, b)
	}
	var d struct {
		ID      string
		Widgets []widget
	}
	json.Unmarshal([]byte(b), &d)
	if len(d.Widgets) != 1 || d.Widgets[0].ID == "" {
		t.Fatalf("widget id not assigned: %s", b)
	}
	for name, body := range map[string]string{
		"bad kql":  `{"name":"D","widgets":[{"title":"t","type":"stat","query":"events | nope"}]}`,
		"bad type": `{"name":"D","widgets":[{"title":"t","type":"3d","query":"events"}]}`,
		"no name":  `{"widgets":[]}`,
		"too many": `{"name":"D","widgets":[` + strings.TrimSuffix(strings.Repeat(`{"title":"t","type":"stat","query":"events"},`, 25), ",") + `]}`,
	} {
		if c, _ := f.call(t, "POST", "/api/dashboards", f.analyst, body); c != 400 {
			t.Errorf("%s accepted: %d", name, c)
		}
	}
	if c, _ := f.call(t, "GET", "/api/dashboards/"+d.ID, f.viewer, ""); c != 200 {
		t.Fatalf("shared get: %d", c)
	}
}

func TestOCSFEndpoint(t *testing.T) {
	f := newFeat(t)
	c, b := f.call(t, "POST", "/api/ocsf/parse", f.viewer, `{"text":"Mar  1 10:00:01 web1 sshd[12]: Failed password for root from 203.0.113.9 port 22\nCEF:0|Acme|FW|1|100|Port scan|8|src=1.1.1.1"}`)
	if c != 200 || !strings.Contains(b, `"count":2`) || !strings.Contains(b, "Authentication") || !strings.Contains(b, "Security Finding") {
		t.Fatalf("parse: %d %s", c, b)
	}
	c, b = f.call(t, "POST", "/api/ocsf/parse", f.viewer, `{"events":[{"time":"2026-03-01T10:00:00Z","source":"syslog","host":"h","level":"high","msg":"Failed password for root","fields":{"user":"root"}}]}`)
	if c != 200 || !strings.Contains(b, `"status":"Failure"`) {
		t.Fatalf("events: %d %s", c, b)
	}
	if c, _ := f.call(t, "POST", "/api/ocsf/parse", f.viewer, `{}`); c != 400 {
		t.Fatalf("empty: %d", c)
	}
}

func TestTeams(t *testing.T) {
	f := newFeat(t)
	if c, _ := f.call(t, "POST", "/api/teams", f.analyst, `{"name":"SOC"}`); c != 403 {
		t.Fatalf("analyst create team: %d", c)
	}
	c, b := f.call(t, "POST", "/api/teams", f.admin, `{"name":"SOC","description":"tier 1"}`)
	if c != 201 {
		t.Fatalf("create: %d %s", c, b)
	}
	var team struct{ ID string }
	json.Unmarshal([]byte(b), &team)
	if c, _ := f.call(t, "POST", "/api/teams", f.admin, `{"name":"soc"}`); c != 409 {
		t.Fatalf("duplicate: %d", c)
	}
	if c, _ := f.call(t, "PUT", "/api/users/sub-1/team", f.admin, `{"team_id":"nope"}`); c != 404 {
		t.Fatalf("unknown team: %d", c)
	}
	if c, _ := f.call(t, "PUT", "/api/users/sub-1/team", f.admin, `{"team_id":"`+team.ID+`"}`); c != 200 {
		t.Fatalf("assign: %d", c)
	}
	if _, b := f.call(t, "GET", "/api/teams", f.viewer, ""); !strings.Contains(b, `"members":1`) {
		t.Fatalf("member count: %s", b)
	}
	if _, b := f.call(t, "GET", "/api/teams/"+team.ID+"/members", f.viewer, ""); !strings.Contains(b, "sub-1") {
		t.Fatalf("members: %s", b)
	}
	if c, _ := f.call(t, "DELETE", "/api/teams/"+team.ID, f.admin, ""); c != 409 {
		t.Fatalf("delete with members: %d", c)
	}
	f.call(t, "PUT", "/api/users/sub-1/team", f.admin, `{"team_id":""}`)
	if c, _ := f.call(t, "DELETE", "/api/teams/"+team.ID, f.admin, ""); c != 200 {
		t.Fatalf("delete empty: %d", c)
	}
}

func TestCorrelationRuleViaAPI(t *testing.T) {
	f := newFeat(t)
	good := `{"name":"Brute force then success","severity":"critical","group_by":"src_ip","window_sec":300,"steps":[{"name":"fails","query":"msg~failed","min":3},{"name":"ok","query":"msg~accepted"}]}`
	if c, b := f.call(t, "PUT", "/api/rules/bf-ok", f.admin, good); c != 200 || !strings.Contains(b, `"steps"`) {
		t.Fatalf("create: %d %s", c, b)
	}
	if _, b := f.call(t, "GET", "/api/rules", f.viewer, ""); !strings.Contains(b, "bf-ok") || !strings.Contains(b, `"min":3`) {
		t.Fatalf("list: %s", b)
	}
	if c, _ := f.call(t, "PUT", "/api/rules/bad", f.admin, `{"name":"x","steps":[{"query":"a=b"}]}`); c != 400 {
		t.Fatalf("one-step accepted: %d", c)
	}
}
