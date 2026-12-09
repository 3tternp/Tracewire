package api

import (
	"encoding/json"
	"io"
	"net/http"
	"testing"
)

type offline struct{}

func (offline) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, io.ErrUnexpectedEOF
}

func TestAnalyzeWindowsXML(t *testing.T) {
	ts, srv := newIntelServer(t)
	defer ts.Close()
	srv.HTTP = &http.Client{Transport: offline{}}
	ev := func(id, pid, ppid, img, cmd string) string {
		return `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>` + id +
			`</EventID><Level>4</Level><TimeCreated SystemTime="2026-03-01T10:00:00Z"/><Computer>WS-9</Computer><Channel>Sysmon</Channel></System><EventData>` +
			`<Data Name="ProcessId">` + pid + `</Data><Data Name="ParentProcessId">` + ppid + `</Data><Data Name="Image">` + img + `</Data>` +
			`<Data Name="CommandLine">` + cmd + `</Data><Data Name="DestinationIp">203.0.113.50</Data></EventData></Event>`
	}
	xml := `<?xml version="1.0"?><Events>` + ev("1", "100", "4", `C:\Windows\explorer.exe`, "explorer") +
		ev("1", "200", "100", `C:\Windows\winword.exe`, "winword") + ev("1", "300", "200", `C:\Windows\powershell.exe`, "powershell -enc AAA") + `</Events>`
	res, b := do(t, "POST", ts.URL+"/api/analyze?filename=sysmon.xml", "", xml)
	if res != 200 {
		t.Fatalf("analyze %d %s", res, b)
	}
	var out struct {
		Events  int `json:"events"`
		Files   []struct{ Format string }
		Classes []countRow
		Chains  []ChainTree
		IOCs    []IOCVerdict
		Flagged int `json:"iocs_flagged"`
	}
	if err := json.Unmarshal([]byte(b), &out); err != nil {
		t.Fatal(err, b)
	}
	if out.Events != 3 || len(out.Files) != 1 || out.Files[0].Format != "winxml" {
		t.Fatalf("detect/parse: %s", b)
	}
	if len(out.Chains) != 1 || out.Chains[0].Nodes != 3 || out.Chains[0].Root.Process != "explorer.exe" {
		t.Fatalf("chains: %+v", out.Chains)
	}
	if len(out.IOCs) == 0 || out.IOCs[0].Value != "203.0.113.50" || out.IOCs[0].Verdict != "listed" ||
		len(out.IOCs[0].Feeds) != 1 || out.IOCs[0].Feeds[0] != "test-feed" || out.IOCs[0].Events != 3 || out.Flagged != 1 {
		t.Fatalf("iocs: %+v", out.IOCs)
	}
	if len(out.Classes) == 0 {
		t.Fatalf("no OCSF classes: %s", b)
	}
}
