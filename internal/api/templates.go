package api

type kqlSample struct {
	Name     string `json:"name"`
	Category string `json:"category"`
	Query    string `json:"query"`
}

var kqlSamples = []kqlSample{
	{"Failed logins in the last hour", "Auth", "events\n| where msg contains \"failed\" and time > ago(1h)\n| order by time desc\n| take 100"},
	{"Failed logins by source IP", "Auth", "events\n| where msg contains \"failed\" and time > ago(24h)\n| summarize count() by src_ip\n| order by count_ desc\n| take 20"},
	{"Windows logon failures (4625)", "Auth", "events\n| where event_id == \"4625\"\n| project time, host, user, src_ip"},
	{"Suspicious PowerShell", "Execution", "events\n| where msg has_any (\"powershell\", \"-enc\", \"bypass\", \"hidden\")\n| order by time desc"},
	{"Threat-intel hits", "Intel", "events\n| where ti.hit == \"true\"\n| summarize count() by host, ti.sources\n| order by count_ desc"},
	{"Errors and above per host", "Baseline", "events\n| where level in (\"error\", \"high\", \"crit\", \"critical\")\n| summarize count() by host\n| order by count_ desc"},
	{"Event volume over time", "Baseline", "events\n| where time > ago(6h)\n| summarize count() by bin(time, 10m)"},
	{"Web 5xx responses", "Web", "events\n| where status >= 500\n| summarize count() by host, status"},
	{"Distinct sources per host", "Baseline", "events\n| summarize dcount(source) by host"},
	{"Top 10 noisiest hosts", "Baseline", "events\n| summarize count() by host\n| top 10 by count_"},
}

type dashboardTemplate struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Widgets     []widget `json:"widgets"`
}

var dashboardTemplates = []dashboardTemplate{
	{"security-overview", "Security overview", "Volume, severity mix, noisiest hosts and threat-intel hits", []widget{
		{Title: "Events (24h)", Type: "stat", Query: "events | where time > ago(24h) | count", W: 3, H: 2},
		{Title: "Errors and above (24h)", Type: "stat", Query: `events | where time > ago(24h) and level in ("error","high","crit","critical") | count`, W: 3, H: 2},
		{Title: "Threat-intel hits (24h)", Type: "stat", Query: `events | where time > ago(24h) and ti.hit == "true" | count`, W: 3, H: 2},
		{Title: "Active hosts (24h)", Type: "stat", Query: "events | where time > ago(24h) | summarize dcount(host)", W: 3, H: 2},
		{Title: "Event rate", Type: "timeseries", Query: "events | where time > ago(6h) | summarize count() by bin(time, 10m)", W: 8, H: 4},
		{Title: "By level", Type: "pie", Query: "events | where time > ago(24h) | summarize count() by level", W: 4, H: 4},
		{Title: "Noisiest hosts", Type: "bar", Query: "events | where time > ago(24h) | summarize count() by host | top 10 by count_", W: 6, H: 4},
		{Title: "Latest high-severity events", Type: "table", Query: `events | where level in ("error","high","crit","critical") | project time, host, level, msg | take 15`, W: 6, H: 4},
	}},
	{"auth-monitoring", "Authentication monitoring", "Failed logins, sources and targets", []widget{
		{Title: "Failed logins (24h)", Type: "stat", Query: `events | where time > ago(24h) and msg contains "failed" | count`, W: 4, H: 2},
		{Title: "Distinct source IPs", Type: "stat", Query: `events | where time > ago(24h) and msg contains "failed" | summarize dcount(src_ip)`, W: 4, H: 2},
		{Title: "Distinct users targeted", Type: "stat", Query: `events | where time > ago(24h) and msg contains "failed" | summarize dcount(user)`, W: 4, H: 2},
		{Title: "Failures over time", Type: "timeseries", Query: `events | where time > ago(12h) and msg contains "failed" | summarize count() by bin(time, 15m)`, W: 8, H: 4},
		{Title: "Top source IPs", Type: "bar", Query: `events | where time > ago(24h) and msg contains "failed" | summarize count() by src_ip | top 10 by count_`, W: 4, H: 4},
		{Title: "Recent failures", Type: "table", Query: `events | where msg contains "failed" | project time, host, user, src_ip, msg | take 15`, W: 12, H: 4},
	}},
	{"web-traffic", "Web traffic", "Status codes, error pages and clients from access logs", []widget{
		{Title: "Requests (24h)", Type: "stat", Query: `events | where time > ago(24h) and source == "access" | count`, W: 4, H: 2},
		{Title: "5xx responses (24h)", Type: "stat", Query: `events | where time > ago(24h) and status >= 500 | count`, W: 4, H: 2},
		{Title: "4xx responses (24h)", Type: "stat", Query: `events | where time > ago(24h) and status >= 400 and status < 500 | count`, W: 4, H: 2},
		{Title: "Requests over time", Type: "timeseries", Query: `events | where time > ago(12h) and source == "access" | summarize count() by bin(time, 15m)`, W: 8, H: 4},
		{Title: "Status codes", Type: "pie", Query: "events | where time > ago(24h) and source == \"access\" | summarize count() by status", W: 4, H: 4},
		{Title: "Top clients", Type: "bar", Query: `events | where time > ago(24h) and source == "access" | summarize count() by src_ip | top 10 by count_`, W: 6, H: 4},
	}},
}
