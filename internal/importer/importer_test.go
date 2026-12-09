package importer

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"strings"
	"testing"

	"github.com/3tternp/tracewire/internal/store"
)

func run(t *testing.T, name, content string, o Options) ([]store.Event, Result) {
	t.Helper()
	var evs []store.Event
	res := File(name, strings.NewReader(content), o, func(e store.Event) { evs = append(evs, e) })
	if len(res) != 1 {
		t.Fatalf("results: %+v", res)
	}
	if res[0].Error != "" {
		t.Fatalf("%s: %s", name, res[0].Error)
	}
	return evs, res[0]
}

func TestAutoDetectAndParse(t *testing.T) {
	cases := []struct {
		name, content, format string
		check                 func(*testing.T, store.Event)
	}{
		{"app.log", `{"timestamp":"2026-03-01T10:00:00Z","host":"h1","level":"ERROR","message":"boom","user":{"id":"7"}}` + "\n", "ndjson",
			func(t *testing.T, e store.Event) {
				if e.Host != "h1" || e.Level != "error" || e.Msg != "boom" || e.Fields["user.id"] != "7" || e.Time.Year() != 2026 {
					t.Errorf("%+v", e)
				}
			}},
		{"eve.json", `{"timestamp":"2026-03-01T10:00:00.5Z","event_type":"alert","src_ip":"1.2.3.4","dest_ip":"10.0.0.1","alert":{"signature":"ET MALWARE X","severity":1}}` + "\n", "ndjson",
			func(t *testing.T, e store.Event) {
				if e.Source != "suricata" || e.Level != "critical" || e.Msg != "ET MALWARE X" {
					t.Errorf("%+v", e)
				}
			}},
		{"ct.json", `{"Records":[{"eventVersion":"1.08","eventTime":"2026-03-01T10:00:00Z","eventSource":"iam.amazonaws.com","eventName":"CreateUser","sourceIPAddress":"5.6.7.8","awsRegion":"us-east-1","errorCode":"AccessDenied","userIdentity":{"arn":"arn:aws:iam::1:user/bob"}}]}`, "cloudtrail",
			func(t *testing.T, e store.Event) {
				if e.Source != "cloudtrail" || e.Fields["src_ip"] != "5.6.7.8" || e.Fields["user"] != "arn:aws:iam::1:user/bob" || e.Level != "warn" || !strings.Contains(e.Msg, "iam.amazonaws.com:CreateUser") {
					t.Errorf("%+v", e)
				}
			}},
		{"a.cef", `Mar  1 10:00:00 fw CEF:0|Acme|FW|1.0|100|Port scan|7|src=9.9.9.9 dst=10.0.0.5 dpt=22 msg=many ports hit rt=1772359200000`, "cef",
			func(t *testing.T, e store.Event) {
				if e.Msg != "Port scan" || e.Level != "high" || e.Fields["src_ip"] != "9.9.9.9" || e.Fields["dest_port"] != "22" || e.Fields["detail"] != "many ports hit" {
					t.Errorf("%+v", e)
				}
			}},
		{"a.leef", "LEEF:1.0|Acme|IDS|2.0|Login failed|src=8.8.4.4\tusrName=root\tdevTime=2026-03-01T10:00:00Z", "leef",
			func(t *testing.T, e store.Event) {
				if e.Msg != "Login failed" || e.Fields["src_ip"] != "8.8.4.4" || e.Fields["user"] != "root" || e.Time.IsZero() {
					t.Errorf("%+v", e)
				}
			}},
		{"auth.log", "Mar  1 10:00:00 web-1 sshd[44]: Failed password for root from 1.2.3.4 port 22 ssh2\n", "syslog",
			func(t *testing.T, e store.Event) {
				if e.Host != "web-1" || e.Fields["program"] != "sshd" || e.Fields["pid"] != "44" || e.Time.Month() != 3 || !strings.HasPrefix(e.Msg, "Failed password") {
					t.Errorf("%+v", e)
				}
			}},
		{"access.log", `203.0.113.9 - bob [01/Mar/2026:10:00:00 +0000] "GET /admin HTTP/1.1" 404 512 "-" "curl/8.0"` + "\n", "apache",
			func(t *testing.T, e store.Event) {
				if e.Fields["src_ip"] != "203.0.113.9" || e.Fields["status"] != "404" || e.Level != "warning" || e.Fields["user_agent"] != "curl/8.0" || e.Time.Hour() != 10 {
					t.Errorf("%+v", e)
				}
			}},
		{"sec.xml", `<?xml version="1.0"?><Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4625</EventID><Level>0</Level><TimeCreated SystemTime="2026-03-01T10:00:00.123Z"/><Computer>DC1</Computer><Channel>Security</Channel></System><EventData><Data Name="TargetUserName">admin</Data><Data Name="IpAddress">6.6.6.6</Data></EventData></Event></Events>`, "winxml",
			func(t *testing.T, e store.Event) {
				if e.Host != "DC1" || e.Fields["event_id"] != "4625" || e.Fields["src_ip"] != "6.6.6.6" || e.Fields["user"] != "admin" || e.Time.IsZero() {
					t.Errorf("%+v", e)
				}
			}},
		{"conn.log", "#separator \\x09\n#path\tconn\n#fields\tts\tid.orig_h\tid.resp_h\tservice\n#types\ttime\taddr\taddr\tstring\n1772359200.5\t10.0.0.5\t1.1.1.1\tdns\n", "zeek",
			func(t *testing.T, e store.Event) {
				if e.Source != "zeek:conn" || e.Fields["src_ip"] != "10.0.0.5" || e.Fields["dest_ip"] != "1.1.1.1" || e.Time.IsZero() {
					t.Errorf("%+v", e)
				}
			}},
		{"export.csv", "Time,Host,Level,Message,user\n2026-03-01 10:00:00,srv1,Warning,disk almost full,svc\n", "csv",
			func(t *testing.T, e store.Event) {
				if e.Host != "srv1" || e.Level != "warning" || e.Msg != "disk almost full" || e.Fields["user"] != "svc" || e.Time.IsZero() {
					t.Errorf("%+v", e)
				}
			}},
		{"notes.txt", "just some line of text\n", "text", func(t *testing.T, e store.Event) {
			if e.Msg != "just some line of text" {
				t.Errorf("%+v", e)
			}
		}},
	}
	for _, c := range cases {
		evs, res := run(t, c.name, c.content, Options{})
		wantFmt := c.format
		if c.name == "eve.json" || c.name == "app.log" {
			wantFmt = "ndjson"
		}
		if res.Format != wantFmt {
			t.Errorf("%s: detected %q, want %q", c.name, res.Format, wantFmt)
		}
		if len(evs) != 1 {
			t.Fatalf("%s: %d events (%+v)", c.name, len(evs), res)
		}
		if evs[0].Fields["import.file"] != c.name {
			t.Errorf("%s: provenance missing", c.name)
		}
		c.check(t, evs[0])
	}
}

func TestSyslogYearAndISO(t *testing.T) {
	evs, _ := run(t, "x", "Dec 31 23:59:59 h cron[1]: tick\n", Options{Year: 2019})
	if evs[0].Time.Year() != 2019 {
		t.Errorf("year: %v", evs[0].Time)
	}
	evs, _ = run(t, "x", "<34>1 2026-03-01T10:00:00Z h su: bad\n<34>1 2026-03-01T10:00:01Z h su: bad\n", Options{Format: "syslog"})
	if len(evs) != 2 || evs[0].Level != "critical" {
		t.Errorf("%+v", evs)
	}
}

func TestOptionsAndSkips(t *testing.T) {
	evs, res := run(t, "x.log", "not syslog\n"+"Mar  1 10:00:00 h a: ok\n", Options{Format: "syslog", Source: "myapp", Host: "fallback"})
	if res.Skipped != 1 || len(evs) != 1 || evs[0].Source != "myapp" {
		t.Errorf("%+v %+v", res, evs)
	}
	evs, _ = run(t, "x", `{"msg":"a"}`+"\n", Options{Host: "dflt"})
	if evs[0].Host != "dflt" {
		t.Errorf("default host: %+v", evs[0])
	}
	_, res2 := run(t, "x", "a\nb\nc\n", Options{Format: "text", Max: 2})
	if res2.Events != 2 || res2.Skipped != 1 {
		t.Errorf("max: %+v", res2)
	}
	out := File("x", strings.NewReader("a"), Options{Format: "bogus"}, func(store.Event) {})
	if out[0].Error == "" {
		t.Error("expected error for unknown format")
	}
}

func TestGzipAndZip(t *testing.T) {
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	w.Write([]byte("Mar  1 10:00:00 h a: from gz\n"))
	w.Close()
	var n int
	res := File("auth.log.gz", &gz, Options{}, func(store.Event) { n++ })
	if n != 1 || res[0].Format != "syslog" || res[0].File != "auth.log" {
		t.Errorf("gz: %+v n=%d", res, n)
	}

	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	f1, _ := zw.Create("a/one.log")
	f1.Write([]byte("Mar  1 10:00:00 h a: one\n"))
	f2, _ := zw.Create("two.json")
	f2.Write([]byte(`{"message":"two"}` + "\n"))
	zw.Close()
	n = 0
	res = File("bundle.zip", &zb, Options{}, func(store.Event) { n++ })
	if len(res) != 2 || n != 2 || res[0].Format != "syslog" || res[1].Format != "ndjson" {
		t.Errorf("zip: %+v n=%d", res, n)
	}
}

func TestJSONArray(t *testing.T) {
	evs, _ := run(t, "a.json", `[{"message":"one"},{"message":"two"}]`, Options{})
	if len(evs) != 2 {
		t.Errorf("%d events", len(evs))
	}
}

func TestWinProcess(t *testing.T) {
	f := map[string]string{"NewProcessId": "0x1a4", "ProcessId": "0x10", "NewProcessName": `C:\Windows\cmd.exe`, "CommandLine": "cmd /c dir"}
	WinProcess(f)
	if f["pid"] != "420" || f["ppid"] != "16" || f["process"] != "cmd.exe" || f["cmd"] != "cmd /c dir" {
		t.Fatalf("4688: %v", f)
	}
	f = map[string]string{"ProcessId": "6001", "ParentProcessId": "5230", "Image": `C:\x\powershell.exe`}
	WinProcess(f)
	if f["pid"] != "6001" || f["ppid"] != "5230" || f["process"] != "powershell.exe" {
		t.Fatalf("sysmon: %v", f)
	}
	f = map[string]string{"TargetUserName": "admin"}
	WinProcess(f)
	if f["pid"] != "" {
		t.Fatalf("non-process event got a pid: %v", f)
	}
}
