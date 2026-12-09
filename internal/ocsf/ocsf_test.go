package ocsf

import (
	"testing"
	"time"

	"github.com/3tternp/tracewire/internal/store"
)

var now = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func TestClassification(t *testing.T) {
	cases := []struct {
		in            string
		class, act    string
		status, shape string
	}{
		{`{"Event":{"System":{"EventID":{"$":"4625"},"Computer":"DC01","TimeCreated":{"@SystemTime":"2026-03-01T10:00:00Z"}},"EventData":{"TargetUserName":"admin","IpAddress":"10.0.0.5"}}}`, "Authentication", "Logon", "Failure", "windows_event_log"},
		{`{"Event":{"System":{"EventID":4688,"Computer":"WS1"},"EventData":{}}}`, "Process Activity", "Launch", "Success", "windows_event_log"},
		{`{"__REALTIME_TIMESTAMP":"1772361600000000","_HOSTNAME":"h1","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"Accepted publickey for bob"}`, "Authentication", "Logon", "Success", "journald"},
		{`Mar  1 10:00:01 web1 sshd[12]: Failed password for invalid user root from 203.0.113.9 port 22`, "Authentication", "Logon", "Failure", "syslog_text"},
		{`CEF:0|Acme|FW|1.0|100|Port scan detected|8|src=198.51.100.7`, "Security Finding", "Create", "Success", "cef"},
		{`{"host":"db1","msg":"DNS query for evil.example","level":"warn"}`, "DNS Activity", "Query", "Success", "generic_json"},
		{`just some text`, "Base Event", "Unknown", "Unknown", "raw_text"},
	}
	for _, c := range cases {
		o := Parse(c.in, now)
		if o["class_name"] != c.class || o["activity_name"] != c.act || o["status"] != c.status || o["metadata"].(map[string]any)["original_format"] != c.shape {
			t.Errorf("%.50s…\n got %v / %v / %v / %v\nwant %v / %v / %v / %v", c.in, o["class_name"], o["activity_name"], o["status"], o["metadata"].(map[string]any)["original_format"], c.class, c.act, c.status, c.shape)
		}
	}
}

func TestFieldsAndObservables(t *testing.T) {
	o := Parse(`Mar  1 10:00:01 web1 sshd[12]: Failed password for root from 203.0.113.9 port 22`, now)
	if o["type_uid"] != 300201 || o["severity"] != "High" || o["status_id"] != 2 {
		t.Fatalf("%v", o)
	}
	if o["src_endpoint"].(map[string]any)["ip"] != "203.0.113.9" || o["actor"].(map[string]any)["user"].(map[string]any)["name"] != "root" {
		t.Fatalf("endpoints: %v", o)
	}
	if len(o["observables"].([]map[string]string)) != 4 {
		t.Fatalf("observables: %v", o["observables"])
	}
	if o["time_iso"].(string)[:10] != "2026-03-01" {
		t.Fatalf("time: %v", o["time_iso"])
	}
	e := FromEvent(&store.Event{Time: now, Source: "syslog", Host: "bastion", Level: "high", Msg: "Failed password for root from 198.51.100.23", Fields: map[string]string{"program": "sshd", "src_ip": "198.51.100.23", "user": "root"}})
	if e["class_name"] != "Authentication" || e["status"] != "Failure" || e["device"].(map[string]any)["hostname"] != "bastion" {
		t.Fatalf("event: %v", e)
	}
}

func TestProcessExtraction(t *testing.T) {
	proc := func(m map[string]any) map[string]any {
		t.Helper()
		p, _ := m["process"].(map[string]any)
		if p == nil {
			t.Fatalf("no process object in %v", m["message"])
		}
		return p
	}
	parent := func(p map[string]any) map[string]any { x, _ := p["parent_process"].(map[string]any); return x }
	now := time.Now()

	// Security 4688: hex ids, NewProcessId is the child, ProcessId its creator.
	p := proc(Parse(`{"Event":{"System":{"EventID":4688,"Computer":"WS1"},"EventData":{"NewProcessId":"0x1a4","ProcessId":"0x10","NewProcessName":"C:\\Windows\\System32\\cmd.exe","ParentProcessName":"C:\\Windows\\explorer.exe","CommandLine":"cmd /c whoami"}}}`, now))
	if p["pid"] != uint64(420) || p["name"] != "cmd.exe" || p["cmd_line"] != "cmd /c whoami" ||
		parent(p)["pid"] != uint64(16) || parent(p)["name"] != "explorer.exe" {
		t.Fatalf("4688: %v", p)
	}
	// Sysmon: decimal ids.
	p = proc(Parse(`{"Event":{"System":{"EventID":1,"Computer":"WS1"},"EventData":{"ProcessId":"6001","ParentProcessId":"5230","Image":"C:\\x\\powershell.exe"}}}`, now))
	if p["pid"] != uint64(6001) || parent(p)["pid"] != uint64(5230) || p["name"] != "powershell.exe" {
		t.Fatalf("sysmon: %v", p)
	}
	// Generic JSON with numeric ids.
	p = proc(Parse(`{"msg":"process create","host":"h","pid":77,"ppid":1,"process":"nginx"}`, now))
	if p["pid"] != uint64(77) || parent(p)["pid"] != uint64(1) || p["name"] != "nginx" {
		t.Fatalf("json: %v", p)
	}
	// Syslog text: pid from prog[pid], no parent known.
	p = proc(Parse(`Mar  1 10:00:01 web1 sshd[1234]: Failed password for root from 1.2.3.4`, now))
	if p["pid"] != uint64(1234) || p["name"] != "sshd" || parent(p) != nil {
		t.Fatalf("syslog: %v", p)
	}
	// journald.
	p = proc(Parse(`{"__REALTIME_TIMESTAMP":"1700000000000000","_HOSTNAME":"h","MESSAGE":"hi","_PID":"42","_COMM":"cron"}`, now))
	if p["pid"] != uint64(42) || p["name"] != "cron" {
		t.Fatalf("journald: %v", p)
	}
	// Stored event round trip, i.e. what the Attack Chains page links to.
	p = proc(FromEvent(&store.Event{Time: now, Msg: "process create", Fields: map[string]string{"pid": "6001", "ppid": "5230", "process": "powershell.exe"}}))
	if p["pid"] != uint64(6001) || parent(p)["pid"] != uint64(5230) {
		t.Fatalf("FromEvent: %v", p)
	}
	// Garbage ids are dropped, and no process fields means no process object.
	if m := Parse(`{"msg":"x","pid":"abc"}`, now); m["process"] != nil {
		t.Fatalf("bad pid kept: %v", m["process"])
	}
	if m := Parse(`just some text`, now); m["process"] != nil {
		t.Fatal("unexpected process object")
	}
}

func TestSysmonClasses(t *testing.T) {
	for id, want := range map[string]string{"1": "Process Activity", "3": "Network Activity", "22": "DNS Activity", "11": "File System Activity"} {
		o := FromEvent(&store.Event{Time: time.Now(), Source: "winevent", Msg: "EventID " + id, Fields: map[string]string{"event_id": id, "provider": "Microsoft-Windows-Sysmon"}})
		if o["class_name"] != want {
			t.Errorf("sysmon %s: got %v want %s", id, o["class_name"], want)
		}
	}
	// the same id from another provider must not be read as Sysmon
	if o := FromEvent(&store.Event{Time: time.Now(), Msg: "EventID 1", Fields: map[string]string{"event_id": "1", "provider": "Other"}}); o["class_name"] == "Process Activity" {
		t.Error("non-sysmon event 1 classified as process")
	}
}
