package logparse

// builtins are the formats Tracewire understands out of the box. Specific
// parsers come first; the generic key=value firewall parser is last.
func builtins() []Parser {
	return []Parser{
		{ID: "linux-auditd", Name: "Linux auditd", Source: "auditd", Pattern: `^type=(?P<audit_type>[A-Z_0-9]+) msg=audit\((?P<time>\d+\.\d+):(?P<audit_id>\d+)\):\s*(?P<msg>.*)$`, KVFrom: "msg"},
		{ID: "cisco-asa", Name: "Cisco ASA", Source: "cisco-asa", Pattern: `^(?:(?P<time>[A-Z][a-z]{2}\s+\d{1,2}\s+(?:\d{4}\s+)?\d{2}:\d{2}:\d{2})\s+)?(?:(?P<host>[^\s:]+)\s*:?\s+)?%ASA-(?P<level>\d)-(?P<code>\d+):\s*(?P<msg>.*)$`},
		{ID: "postgres", Name: "PostgreSQL server log", Source: "postgres", Pattern: `^(?P<time>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)? [A-Z]{2,5}) \[(?P<pid>\d+)\] (?:(?P<user>[^@\s]+)@(?P<db>\S+) )?(?P<level>DEBUG\d?|INFO|NOTICE|WARNING|ERROR|LOG|FATAL|PANIC|STATEMENT|DETAIL|HINT):\s+(?P<msg>.*)$`},
		{ID: "mysql-error", Name: "MySQL / MariaDB error log", Source: "mysql", Pattern: `^(?P<time>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<thread>\d+)\s+\[(?P<level>Note|System|Warning|Error|Info)\]\s+(?:\[(?P<code>MY-\d+)\]\s+)?(?:\[(?P<subsystem>[^\]]+)\]\s+)?(?P<msg>.*)$`},
		{ID: "mssql-errorlog", Name: "Microsoft SQL Server error log", Source: "mssql", Pattern: `^(?P<time>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+)\s+(?P<spid>(?:spid|Server|Logon|Backup)\S*)\s+(?P<msg>.*)$`},
		{ID: "firewall-kv", Name: "Firewall key=value (FortiGate, iptables, SonicWall, pfSense)", Source: "firewall", Kind: "kv", MinPairs: 4, Require: []string{"srcip", "src", "dstip", "dst", "sourceip", "destip"}},
	}
}
