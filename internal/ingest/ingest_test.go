package ingest

import (
	"strings"
	"testing"
)

func TestParseJSONNDJSON(t *testing.T) {
	evs, err := ParseJSON(strings.NewReader(`{"message":"hi","host":"h","level":"WARN","src_ip":"1.2.3.4"}` + "\n" + `{"msg":"two","time":"2026-01-02T03:04:05Z"}`))
	if err != nil || len(evs) != 2 {
		t.Fatalf("err=%v n=%d", err, len(evs))
	}
	if evs[0].Level != "warn" || evs[0].Fields["src_ip"] != "1.2.3.4" || evs[0].Source != "http" {
		t.Fatalf("bad mapping: %+v", evs[0])
	}
	if evs[1].Time.Year() != 2026 {
		t.Fatal("time not parsed")
	}
}

func TestParseSyslog(t *testing.T) {
	e := ParseSyslog("<34>Oct 11 22:14:15 web-1 sshd[99]: Failed login for root")
	if e.Host != "web-1" || e.Level != "crit" || e.Fields["program"] != "sshd" || e.Msg != "Failed login for root" {
		t.Fatalf("bad syslog parse: %+v", e)
	}
	if ParseSyslog("garbage").Msg != "garbage" {
		t.Fatal("fallback failed")
	}
}
