package ingest

import (
	"testing"
	"time"

	"github.com/3tternp/tracewire/internal/logparse"
)

var tnow = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func TestWindowsAgentJSON(t *testing.T) {
	p := NewPipeline(nil)
	// Winlogbeat 8: process creation with nested event_data
	ev, via := p.Parse(`{"@timestamp":"2026-03-01T10:00:00.000Z","host":{"name":"WS-014"},"winlog":{"channel":"Microsoft-Windows-Sysmon/Operational","provider_name":"Microsoft-Windows-Sysmon","computer_name":"WS-014.corp.local","event_id":"1","event_data":{"ProcessId":"6001","ParentProcessId":"5230","Image":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","CommandLine":"powershell -enc AAA","User":"CORP\\alice"}},"message":"Process Create"}`, "http", tnow)
	f := ev.Fields
	if via != "json" || ev.Source != "windows" || ev.Host != "WS-014.corp.local" || f["event_id"] != "1" || f["pid"] != "6001" || f["ppid"] != "5230" || f["process"] != "powershell.exe" || f["user"] != `CORP\alice` || ev.Time.Hour() != 10 || ev.Msg != "Process Create" {
		t.Fatalf("winlogbeat sysmon: via=%s %+v", via, ev)
	}
	// NXLog flat JSON: failed logon
	ev, via = p.Parse(`{"EventTime":"2026-03-01 10:05:00","Hostname":"DC01","EventID":4625,"Channel":"Security","SourceName":"Microsoft-Windows-Security-Auditing","Severity":"AUDIT_FAILURE","TargetUserName":"admin","IpAddress":"203.0.113.9","Message":"An account failed to log on."}`, "tcp", tnow)
	if via != "json" || ev.Host != "DC01" || ev.Fields["event_id"] != "4625" || ev.Fields["src_ip"] != "203.0.113.9" || ev.Fields["user"] != "admin" || ev.Msg != "An account failed to log on." || ev.Source != "windows" {
		t.Fatalf("nxlog: %+v", ev)
	}
	// Security 4688 via wevtutil-style nesting, hex ids
	ev, _ = p.Parse(`{"Event":{"System":{"EventID":4688,"Computer":"WS1","Channel":"Security"},"EventData":{"NewProcessId":"0x1a4","ProcessId":"0x10","NewProcessName":"C:\\Windows\\cmd.exe","CommandLine":"cmd /c dir"}}}`, "http", tnow)
	if ev.Fields["pid"] != "420" || ev.Fields["ppid"] != "16" || ev.Fields["process"] != "cmd.exe" || ev.Host != "WS1" {
		t.Fatalf("4688: %+v", ev)
	}
}

func TestLinuxAndGenericJSON(t *testing.T) {
	p := NewPipeline(nil)
	ev, via := p.Parse(`{"__REALTIME_TIMESTAMP":"1772366400000000","_HOSTNAME":"web1","MESSAGE":"Failed password for root from 1.2.3.4","SYSLOG_IDENTIFIER":"sshd","_PID":"811","PRIORITY":"3"}`, "http", tnow)
	if via != "json" || ev.Source != "journald" || ev.Host != "web1" || ev.Level != "error" || ev.Fields["program"] != "sshd" || ev.Time.Unix() != 1772366400 {
		t.Fatalf("journald: %+v", ev)
	}
	ev, _ = p.Parse(`{"@timestamp":"2026-03-01T10:00:00Z","host":{"name":"api-3"},"log":{"level":"WARN"},"message":"slow query","labels":{"team":"core"}}`, "http", tnow)
	if ev.Host != "api-3" || ev.Level != "warning" || ev.Msg != "slow query" || ev.Fields["labels.team"] != "core" {
		t.Fatalf("ecs json: %+v", ev)
	}
}

func TestPipelineRouting(t *testing.T) {
	p := NewPipeline(nil)
	cases := []struct {
		line, via, host, level string
	}{
		{`<27>2026-03-01 10:00:00.123 UTC [4411] app@orders ERROR:  deadlock detected`, "postgres", "", "error"},
		{`<14>Mar  1 10:00:00 fw1 date=2026-03-01 time=10:00:00 devname="FGT" level="warning" srcip=1.2.3.4 dstip=10.0.0.5 action="deny" proto=6`, "firewall-kv", "FGT", "warning"},
		{`<14>Mar  1 10:00:00 db7 type=USER_AUTH msg=audit(1772366400.1:9): pid=1 uid=0 res=failed`, "linux-auditd", "db7", "info"},
		{`<34>Mar  1 10:00:00 web-1 sshd[99]: Failed password for root from 1.2.3.4`, "syslog", "web-1", "crit"},
		{`CEF:0|Acme|Firewall|1.0|100|Port scan detected|8|src=198.51.100.7`, "cef", "", ""},
		{`just a plain line`, "raw", "", ""},
	}
	for _, c := range cases {
		ev, via := p.Parse(c.line, "syslog-udp", tnow)
		if via != c.via || (c.host != "" && ev.Host != c.host) || (c.level != "" && ev.Level != c.level) {
			t.Errorf("%q: via=%s host=%s level=%s, want %s %s %s", c.line, via, ev.Host, ev.Level, c.via, c.host, c.level)
		}
		if ev.Time.IsZero() || ev.Msg == "" {
			t.Errorf("%q: missing time or msg: %+v", c.line, ev)
		}
	}
	_, cs := p.Status()
	if len(cs) != 1 || cs[0].Lines != 6 || cs[0].Parsed != 5 {
		t.Errorf("stats: %+v", cs)
	}
}

func TestUserParserWrappedInSyslogHeader(t *testing.T) {
	p := NewPipeline(nil)
	if err := p.Reg.SetUser([]logparse.Parser{{ID: "vendorx", Name: "VendorX", Pattern: `^VX\|(?P<time>\d+)\|(?P<level>\w+)\|(?P<user>[^|]+)\|(?P<msg>.*)$`}}); err != nil {
		t.Fatal(err)
	}
	// bare, and inside a syslog header (host and level come from the header)
	ev, via := p.Parse(`VX|1772366400|WARN|jdoe|token rejected`, "syslog-tcp", tnow)
	if via != "vendorx" || ev.Level != "warning" || ev.Fields["user"] != "jdoe" || ev.Time.Unix() != 1772366400 {
		t.Fatalf("bare: %s %+v", via, ev)
	}
	ev, via = p.Parse(`<12>Mar  1 10:00:00 appliance-9 VX|1772366400|ERROR|root|locked`, "syslog-udp", tnow)
	if via != "vendorx" || ev.Host != "appliance-9" || ev.Level != "error" {
		t.Fatalf("wrapped: %s %+v", via, ev)
	}
}

func TestBuiltinsInsideSyslogHeader(t *testing.T) {
	p := NewPipeline(nil)
	now := time.Date(2026, 12, 9, 20, 0, 0, 0, time.UTC)
	for line, want := range map[string]string{
		`<86>Dec  9 19:30:02 web-1 auditd[9]: type=USER_AUTH msg=audit(1765300202.123:77): pid=4121 acct="admin" res=failed`:              "linux-auditd",
		`<14>Dec  9 19:30:05 db-1 postgres[88]: 2026-12-09 19:30:05.123 UTC [88] FATAL:  password authentication failed for user "app"`:   "postgres",
		`<14>Dec  9 19:30:06 db-2 mysqld: 2026-12-09T19:30:06.000000Z 12 [Warning] [MY-010055] [Server] IP address could not be resolved`: "mysql-error",
	} {
		ev, via := p.Parse(line, "t", now)
		if via != want || ev.Host == "" {
			t.Errorf("%q → via=%s host=%q, want %s", line, via, ev.Host, want)
		}
	}
}

func TestCiscoASAHeaderForms(t *testing.T) {
	p := NewPipeline(nil)
	now := time.Date(2026, 12, 9, 20, 0, 0, 0, time.UTC)
	for _, line := range []string{
		`<166>Dec 09 2026 19:30:04 asa-1 : %ASA-4-106023: Deny tcp src outside:203.0.113.50/4433 dst inside:10.0.0.8/22 by access-group "OUT"`,
		`<166>Dec  9 19:30:04 asa-1: %ASA-4-106023: Deny tcp src outside:203.0.113.50/4433 dst inside:10.0.0.8/22 by access-group "OUT"`,
	} {
		ev, via := p.Parse(line, "t", now)
		if via != "cisco-asa" || ev.Host != "asa-1" || ev.Level != "warning" {
			t.Errorf("%q → via=%s host=%q level=%q", line, via, ev.Host, ev.Level)
		}
	}
}
