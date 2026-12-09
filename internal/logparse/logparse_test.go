package logparse

import (
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func TestBuiltins(t *testing.T) {
	r := NewRegistry()
	cases := []struct {
		line, parser string
		check        func(t *testing.T, f map[string]string, host, level, msg string, ts time.Time)
	}{
		{`type=USER_LOGIN msg=audit(1772366400.123:991): pid=811 uid=0 auid=1000 ses=4 res=failed exe="/usr/sbin/sshd" addr=203.0.113.9`, "linux-auditd",
			func(t *testing.T, f map[string]string, _, _, _ string, ts time.Time) {
				if f["audit_type"] != "USER_LOGIN" || f["res"] != "failed" || f["exe"] != "/usr/sbin/sshd" || f["addr"] != "203.0.113.9" || ts.Unix() != 1772366400 {
					t.Errorf("auditd: %v %v", f, ts)
				}
			}},
		{`2026-03-01 10:00:00.123 UTC [4411] app@orders ERROR:  duplicate key value violates unique constraint "pk"`, "postgres",
			func(t *testing.T, f map[string]string, _, level, msg string, ts time.Time) {
				if f["user"] != "app" || f["db"] != "orders" || f["pid"] != "4411" || level != "error" || !strings.HasPrefix(msg, "duplicate key") || ts.Hour() != 10 {
					t.Errorf("postgres: %v %s %s %v", f, level, msg, ts)
				}
			}},
		{`2026-03-01T10:00:00.123456Z 12 [Warning] [MY-010055] [Server] IP address '10.0.0.7' could not be resolved`, "mysql-error",
			func(t *testing.T, f map[string]string, _, level, _ string, ts time.Time) {
				if f["code"] != "MY-010055" || f["subsystem"] != "Server" || level != "warning" || ts.Minute() != 0 {
					t.Errorf("mysql: %v %s", f, level)
				}
			}},
		{`2026-03-01 10:00:00.12 Logon       Login failed for user 'sa'. Reason: Password did not match. [CLIENT: 10.0.0.5]`, "mssql-errorlog",
			func(t *testing.T, f map[string]string, _, _, msg string, _ time.Time) {
				if !strings.Contains(msg, "Login failed for user 'sa'") {
					t.Errorf("mssql: %v %s", f, msg)
				}
			}},
		{`Mar  1 10:00:00 fw1 %ASA-4-106023: Deny tcp src outside:198.51.100.7/4444 dst inside:10.0.0.5/22 by access-group "OUT"`, "cisco-asa",
			func(t *testing.T, f map[string]string, host, level, _ string, ts time.Time) {
				if host != "fw1" || level != "warning" || f["code"] != "106023" || ts.Month() != 3 {
					t.Errorf("asa: %v %s %s", f, host, level)
				}
			}},
		{`date=2026-03-01 time=10:00:00 devname="FGT-1" type="traffic" level="warning" srcip=198.51.100.7 srcport=4444 dstip=10.0.0.5 dstport=22 action="deny" proto=6`, "firewall-kv",
			func(t *testing.T, f map[string]string, host, level, _ string, ts time.Time) {
				if host != "FGT-1" || level != "warning" || f["src_ip"] != "198.51.100.7" || f["dest_port"] != "22" || f["action"] != "deny" || ts.Hour() != 10 {
					t.Errorf("fortigate: %v %s %s %v", f, host, level, ts)
				}
			}},
		{`Mar  1 10:00:00 gw kernel: IN=eth0 OUT= SRC=203.0.113.50 DST=10.0.0.5 LEN=60 PROTO=TCP SPT=51234 DPT=22`, "firewall-kv",
			func(t *testing.T, f map[string]string, _, _, _ string, _ time.Time) {
				if f["src_ip"] != "203.0.113.50" || f["dest_ip"] != "10.0.0.5" || f["dest_port"] != "22" {
					t.Errorf("iptables: %v", f)
				}
			}},
	}
	for _, c := range cases {
		ev, p, ok := r.Parse(c.line, now)
		if !ok || p.ID != c.parser {
			id := ""
			if p != nil {
				id = p.ID
			}
			t.Errorf("%q parsed by %q, want %s", c.line[:30], id, c.parser)
			continue
		}
		c.check(t, ev.Fields, ev.Host, ev.Level, ev.Msg, ev.Time)
	}
	// ordinary lines are not claimed
	for _, l := range []string{`Mar  1 10:00:01 web1 sshd[1234]: Failed password for root`, `hello world`, `a=1 b=2`} {
		if _, p, ok := r.Parse(l, now); ok {
			t.Errorf("%q wrongly claimed by %s", l, p.ID)
		}
	}
}

func TestTokenizeAndBuildProprietary(t *testing.T) {
	// An invented vendor format: "<epoch>|<level>|<zone>|<user>|<src ip>|<action text>"
	sample := `1772366400|WARN|DMZ-3|jdoe|203.0.113.9|login rejected: bad token`
	toks := Tokenize(sample)
	idx := func(text string) int {
		for i, tk := range toks {
			if tk.Text == text {
				return i
			}
		}
		t.Fatalf("no token %q in %+v", text, toks)
		return -1
	}
	if toks[0].Type != "time" || toks[0].Suggest != "time" {
		t.Fatalf("epoch not recognised as time: %+v", toks[0])
	}
	last := len(toks) - 1
	sels := []Selection{
		{From: 0, To: 0, Name: "time"}, {From: idx("WARN"), To: idx("WARN"), Name: "level"},
		{From: idx("DMZ-3"), To: idx("DMZ-3"), Name: "zone"}, {From: idx("jdoe"), To: idx("jdoe"), Name: "user"},
		{From: idx("203.0.113.9"), To: idx("203.0.113.9"), Name: "src_ip"}, {From: idx("login"), To: last, Name: "msg"},
	}
	pat, err := Build(sample, sels, false)
	if err != nil {
		t.Fatal(err)
	}
	p := Parser{ID: "vendorx", Name: "VendorX", Pattern: pat, TimeFormat: GuessTimeFormat("1772366400")}
	res, err := Test(p, []string{
		sample,
		`1772366460|ERROR|LAN-1|root|10.1.2.3|account locked after 5 attempts`,
		`1772366520|INFO|DMZ-3|amy|8.8.8.8|login ok`,
		`not in this format at all`,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []bool{true, true, true, false} {
		if res[i].Matched != want {
			t.Errorf("line %d matched=%v want %v (pattern %s)", i, res[i].Matched, want, pat)
		}
	}
	r0, r1 := res[0], res[1]
	if r0.Level != "warning" || r0.Fields["zone"] != "DMZ-3" || r0.Fields["src_ip"] != "203.0.113.9" || r0.Msg != "login rejected: bad token" || r0.Time.Unix() != 1772366400 {
		t.Errorf("line 0: %+v", r0)
	}
	if r1.Level != "error" || r1.Fields["user"] != "root" || r1.Fields["src_ip"] != "10.1.2.3" || r1.Msg != "account locked after 5 attempts" {
		t.Errorf("line 1: %+v", r1)
	}
}

func TestBuildTimeAndQuotedAndKey(t *testing.T) {
	sample := `Mar  1 10:00:01 web-7 appd: user="alice smith" action=login result=fail`
	toks := Tokenize(sample)
	var sels []Selection
	for i, tk := range toks {
		switch {
		case tk.Type == "time":
			sels = append(sels, Selection{From: i, To: i, Name: "time"})
		case tk.Suggest != "":
			sels = append(sels, Selection{From: i, To: i, Name: tk.Suggest})
		}
	}
	pat, err := Build(sample, sels, false)
	if err != nil {
		t.Fatal(err)
	}
	p := Parser{ID: "appd", Name: "appd", Pattern: pat, TimeFormat: "auto"}
	res, err := Test(p, []string{sample, `Dec 31 23:59:59 web-7 appd: user="bob" action=logout result=ok`}, now)
	if err != nil {
		t.Fatal(err)
	}
	if !res[0].Matched || res[0].Fields["user"] != "alice smith" || res[0].Fields["action"] != "login" || res[0].Fields["result"] != "fail" || res[0].Time.Month() != 3 || res[0].Time.Year() != 2026 {
		t.Errorf("sample: %+v pattern %s", res[0], pat)
	}
	if !res[1].Matched || res[1].Fields["user"] != "bob" || res[1].Time.Month() != 12 || res[1].Time.Year() != 2025 {
		t.Errorf("second (december line read in march must be last year): %+v", res[1])
	}
}

func TestBuildValidation(t *testing.T) {
	line := `a b c`
	for name, sels := range map[string][]Selection{
		"none":     nil,
		"bad name": {{From: 0, To: 0, Name: "1x"}},
		"dup name": {{From: 0, To: 0, Name: "x"}, {From: 2, To: 2, Name: "x"}},
		"overlap":  {{From: 0, To: 2, Name: "x"}, {From: 2, To: 2, Name: "y"}},
		"space":    {{From: 1, To: 1, Name: "x"}},
		"range":    {{From: 0, To: 99, Name: "x"}},
	} {
		if _, err := Build(line, sels, false); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestRegistryHotSwap(t *testing.T) {
	r := NewRegistry()
	line := `ZED|1772366400|boom`
	if _, _, ok := r.Parse(line, now); ok {
		t.Fatal("matched before parser existed")
	}
	if err := r.SetUser([]Parser{{ID: "zed", Name: "Zed", Pattern: `^ZED\|(?P<time>\d+)\|(?P<msg>.*)$`}}); err != nil {
		t.Fatal(err)
	}
	ev, p, ok := r.Parse(line, now)
	if !ok || p.ID != "zed" || ev.Msg != "boom" || ev.Time.Unix() != 1772366400 || ev.Source != "zed" {
		t.Fatalf("after SetUser: %v %v %+v", ok, p, ev)
	}
	// a bad set changes nothing
	if err := r.SetUser([]Parser{{ID: "bad", Name: "x", Pattern: `(unclosed`}}); err == nil {
		t.Fatal("bad pattern accepted")
	}
	if _, _, ok := r.Parse(line, now); !ok {
		t.Fatal("failed SetUser dropped the working parser")
	}
	if err := r.SetUser(nil); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := r.Parse(line, now); ok {
		t.Fatal("still matching after removal")
	}
	var hits int64
	for _, in := range r.List() {
		if in.ID == "zed" {
			hits = in.Hits
		}
	}
	_ = hits
}

func TestCompileRejects(t *testing.T) {
	for name, p := range map[string]Parser{
		"id":      {ID: "Bad ID", Pattern: `(?P<a>x)`},
		"nogroup": {ID: "x", Pattern: `abc`},
		"syntax":  {ID: "x", Pattern: `(?P<a>[)`},
		"kind":    {ID: "x", Kind: "weird", Pattern: `(?P<a>x)`},
		"empty":   {ID: "x"},
		"tfmt":    {ID: "x", Pattern: `(?P<a>x)`, TimeFormat: "2006-99-99"},
	} {
		if err := p.Compile(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestParseTime(t *testing.T) {
	for in, want := range map[string]string{
		"2026-03-01T10:00:00Z":       "2026-03-01T10:00:00Z",
		"2026-03-01 10:00:00,250":    "2026-03-01T10:00:00.25Z",
		"01/Mar/2026:10:00:00 +0200": "2026-03-01T08:00:00Z",
		"1772366400":                 "2026-03-01T12:00:00Z",
		"1772366400123":              "2026-03-01T12:00:00.123Z",
		"2026-03-01 10:00:00 UTC":    "2026-03-01T10:00:00Z",
	} {
		got, ok := ParseTime(in, "auto", now)
		if !ok || got.Format(time.RFC3339Nano) != want {
			t.Errorf("%q -> %v %v, want %s", in, got, ok, want)
		}
	}
	if _, ok := ParseTime("yesterday", "auto", now); ok {
		t.Error("garbage parsed")
	}
}
