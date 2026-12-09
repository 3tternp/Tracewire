// Package ocsf maps raw logs and stored events onto the Open Cybersecurity Schema Framework
// (https://schema.ocsf.io): it detects the source shape, picks the most fitting event class and
// activity, and emits a spec-shaped object with the fields analysts use (class/category, activity,
// severity, status, actor, endpoints, observables, raw_data). It is schema-light on purpose: it
// does not carry every optional attribute in the specification.
package ocsf

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/3tternp/tracewire/internal/store"
)

const Version = "1.3.0"

type class struct {
	UID         int
	Name        string
	CategoryUID int
	Category    string
}

var (
	clsAuth    = class{3002, "Authentication", 3, "Identity & Access Management"}
	clsProcess = class{1007, "Process Activity", 1, "System Activity"}
	clsFile    = class{1001, "File System Activity", 1, "System Activity"}
	clsJob     = class{1006, "Scheduled Job Activity", 1, "System Activity"}
	clsNetwork = class{4001, "Network Activity", 4, "Network Activity"}
	clsDNS     = class{4003, "DNS Activity", 4, "Network Activity"}
	clsFinding = class{2001, "Security Finding", 2, "Findings"}
	clsBase    = class{0, "Base Event", 0, "Uncategorized"}
)

// Classes lists the event classes this mapper can emit.
func Classes() []map[string]any {
	var out []map[string]any
	for _, c := range []class{clsAuth, clsProcess, clsFile, clsJob, clsNetwork, clsDNS, clsFinding, clsBase} {
		out = append(out, map[string]any{"class_uid": c.UID, "class_name": c.Name, "category_uid": c.CategoryUID, "category_name": c.Category})
	}
	return out
}

var severityID = map[string]int{"info": 1, "informational": 1, "low": 2, "warn": 3, "warning": 3, "medium": 3, "error": 4, "high": 4, "critical": 5, "crit": 5, "fatal": 6}
var severityName = map[int]string{0: "Unknown", 1: "Informational", 2: "Low", 3: "Medium", 4: "High", 5: "Critical", 6: "Fatal"}
var statusID = map[string]int{"Success": 1, "Failure": 2, "Unknown": 0}

type record struct {
	shape, source, eventID, host, user, ip, action, severity, message, raw string
	t                                                                      time.Time
	proc                                                                   procInfo
	sysmon                                                                 bool // event ids follow Microsoft-Windows-Sysmon
}

// procInfo is the process a log line is about and, when the source reports
// it, that process's parent.
type procInfo struct {
	pid, ppid, name, parentName, cmd string
}

func (p procInfo) any() bool { return p.pid != "" || p.name != "" || p.ppid != "" }

// pidStr normalises a process id: decimal stays as is, Windows hex ("0x1a4")
// becomes decimal, anything that is not a non-negative integer is dropped.
func pidStr(s string) string {
	s = strings.TrimSpace(s)
	base := 10
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		s, base = s[2:], 16
	}
	n, err := strconv.ParseUint(s, base, 64)
	if err != nil {
		return ""
	}
	return strconv.FormatUint(n, 10)
}

func baseName(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 && i < len(p)-1 {
		return p[i+1:]
	}
	return p
}

var (
	reSyslog = regexp.MustCompile(`^(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([\w.\-/]+)(?:\[(\d+)\])?:\s*(.*)$`)
	reUser   = regexp.MustCompile(`for (?:invalid user )?(\S+)`)
	reFrom   = regexp.MustCompile(`from (\d+\.\d+\.\d+\.\d+)`)
	reIP     = regexp.MustCompile(`\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b`)
	reSrc    = regexp.MustCompile(`\bsrc=(\S+)`)
	reAuth   = regexp.MustCompile(`logon|login|logoff|logout|signed? ?in|password|publickey|authentication failure`)
)

func str(m map[string]any, keys ...string) string {
	for _, k := range keys {
		switch v := m[k].(type) {
		case string:
			if v != "" {
				return v
			}
		case float64:
			return strconv.FormatFloat(v, 'f', -1, 64)
		case json.Number:
			return v.String()
		}
	}
	return ""
}

func parseTime(s string, def time.Time) time.Time {
	for _, l := range []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(l, s); err == nil {
			return t.UTC()
		}
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 1e9 {
		if n > 1e12 {
			return time.UnixMilli(n).UTC()
		}
		return time.Unix(n, 0).UTC()
	}
	return def
}

func cefSeverity(s string) string {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	switch {
	case err != nil:
		return "info"
	case n >= 9:
		return "critical"
	case n >= 7:
		return "high"
	case n >= 4:
		return "medium"
	case n >= 1:
		return "low"
	}
	return "info"
}

func flatten(input string, now time.Time) record {
	text := strings.TrimSpace(input)
	var obj map[string]any
	if strings.HasPrefix(text, "{") && json.Unmarshal([]byte(text), &obj) == nil {
		return flattenJSON(obj, text, now)
	}
	if strings.HasPrefix(text, "CEF:") {
		p := strings.Split(text, "|")
		at := func(i int) string {
			if i < len(p) {
				return p[i]
			}
			return ""
		}
		ip := ""
		if m := reSrc.FindStringSubmatch(text); m != nil {
			ip = m[1]
		}
		act := at(5)
		if act == "" {
			act = text
		}
		return record{shape: "cef", t: now, source: orStr(at(2), "CEF"), eventID: at(4), ip: ip, action: act, severity: cefSeverity(at(6)), message: text, raw: text}
	}
	if m := reSyslog.FindStringSubmatch(text); m != nil {
		t := now
		if pt, err := time.Parse("Jan _2 15:04:05 2006", m[1]+" "+strconv.Itoa(now.Year())); err == nil {
			t = pt.UTC()
		}
		src := "Linux Syslog"
		if strings.Contains(m[3], "sshd") || strings.Contains(m[3], "sudo") || strings.Contains(m[3], "login") {
			src = "Linux Auth"
		}
		r := record{shape: "syslog_text", t: t, source: src, eventID: m[3], host: m[2], action: m[5], message: m[5], raw: text, severity: "info",
			proc: procInfo{pid: pidStr(m[4]), name: m[3]}}
		if u := reUser.FindStringSubmatch(m[5]); u != nil {
			r.user = u[1]
		}
		if f := reFrom.FindStringSubmatch(m[5]); f != nil {
			r.ip = f[1]
		}
		if regexp.MustCompile(`(?i)fail|invalid|deny|denied`).MatchString(m[5]) {
			r.severity = "high"
		}
		return r
	}
	r := record{shape: "raw_text", t: now, source: "Unknown", action: text, message: text, raw: text, severity: "info"}
	if m := reIP.FindStringSubmatch(text); m != nil {
		r.ip = m[1]
	}
	return r
}

func orStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// windowsProc reads the process of Security 4688 (NewProcessId is the new
// process and ProcessId its creator) or of Sysmon (ProcessId and ParentProcessId).
func windowsProc(d map[string]any) procInfo {
	if d == nil {
		return procInfo{}
	}
	if d["NewProcessId"] != nil {
		return procInfo{pid: pidStr(str(d, "NewProcessId")), ppid: pidStr(str(d, "ProcessId")),
			name: baseName(str(d, "NewProcessName")), parentName: baseName(str(d, "ParentProcessName")), cmd: str(d, "CommandLine")}
	}
	return procInfo{pid: pidStr(str(d, "ProcessId")), ppid: pidStr(str(d, "ParentProcessId")),
		name: baseName(str(d, "Image")), parentName: baseName(str(d, "ParentImage")), cmd: str(d, "CommandLine")}
}

func flattenJSON(o map[string]any, raw string, now time.Time) record {
	// Windows wevtutil JSON: {"Event":{"System":{...},"EventData":{...}}}
	if ev, ok := o["Event"].(map[string]any); ok {
		if sys, ok := ev["System"].(map[string]any); ok {
			data, _ := ev["EventData"].(map[string]any)
			eid := ""
			switch v := sys["EventID"].(type) {
			case map[string]any:
				eid = str(v, "$", "#text")
			default:
				eid = str(sys, "EventID")
			}
			ts := now
			if tc, ok := sys["TimeCreated"].(map[string]any); ok {
				ts = parseTime(str(tc, "@SystemTime", "SystemTime"), now)
			}
			prov, _ := sys["Provider"].(map[string]any)
			sm := strings.Contains(strings.ToLower(str(prov, "@Name", "Name")+str(sys, "Channel")), "sysmon")
			return record{shape: "windows_event_log", sysmon: sm, t: ts, source: "Windows Security", eventID: eid, host: str(sys, "Computer"),
				user: orStr(str(data, "TargetUserName"), str(data, "SubjectUserName")), ip: str(data, "IpAddress"), severity: "info", raw: raw,
				proc: windowsProc(data)}
		}
	}
	// journald
	if o["__REALTIME_TIMESTAMP"] != nil || o["SYSLOG_IDENTIFIER"] != nil || o["_HOSTNAME"] != nil {
		msg := str(o, "MESSAGE")
		ts := now
		if us, err := strconv.ParseInt(str(o, "__REALTIME_TIMESTAMP"), 10, 64); err == nil {
			ts = time.UnixMicro(us).UTC()
		}
		return record{shape: "journald", t: ts, source: "Linux Syslog", eventID: orStr(str(o, "SYSLOG_IDENTIFIER"), "syslog"), host: str(o, "_HOSTNAME"), user: str(o, "_UID"), action: msg, message: msg, severity: "info", raw: raw,
			proc: procInfo{pid: pidStr(str(o, "_PID")), name: orStr(str(o, "_COMM"), str(o, "SYSLOG_IDENTIFIER")), cmd: str(o, "_CMDLINE")}}
	}
	shape := "generic_json"
	if o["action"] != nil || o["source"] != nil {
		shape = "normalized_event"
	}
	msg := str(o, "message", "msg")
	act := orStr(str(o, "action"), msg)
	return record{shape: shape, t: parseTime(str(o, "timestamp", "time", "@timestamp"), now),
		source: orStr(str(o, "source", "product", "vendor"), "Unknown"), eventID: str(o, "event_id", "id"),
		host: str(o, "hostname", "host", "computer"), user: str(o, "username", "user"), ip: str(o, "ip_address", "ip", "src_ip"),
		action: act, message: orStr(msg, act), severity: orStr(str(o, "severity", "level"), "info"), raw: raw,
		proc: procInfo{pid: pidStr(str(o, "pid", "process_id", "ProcessId")), ppid: pidStr(str(o, "ppid", "parent_pid", "ParentProcessId")),
			name: orStr(str(o, "process", "process_name", "Image", "image", "exe"), ""), parentName: str(o, "parent_process", "parent_name", "ParentImage"),
			cmd: str(o, "cmd", "cmdline", "command_line", "CommandLine")}}
}

type verdict struct {
	cls      class
	activity string
	id       int
	status   string
}

var winAuth = map[string]verdict{
	"4624": {clsAuth, "Logon", 1, "Success"}, "4625": {clsAuth, "Logon", 1, "Failure"}, "4634": {clsAuth, "Logoff", 2, "Success"},
	"4648": {clsAuth, "Logon", 1, "Success"}, "4672": {clsAuth, "Logon", 1, "Success"}, "4776": {clsAuth, "Authentication Ticket", 3, "Success"},
}

// sysmon maps Sysmon event ids to OCSF classes.
var sysmon = map[string]verdict{
	"1": {clsProcess, "Launch", 1, "Success"}, "5": {clsProcess, "Terminate", 2, "Success"},
	"3": {clsNetwork, "Traffic", 6, "Success"}, "22": {clsDNS, "Query", 1, "Success"},
	"11": {clsFile, "Create", 2, "Success"}, "23": {clsFile, "Delete", 4, "Success"}, "26": {clsFile, "Delete", 4, "Success"},
	"2": {clsFile, "Update", 3, "Success"}, "12": {clsBase, "Unknown", 0, "Unknown"},
}

func classify(r record) verdict {
	if r.sysmon {
		if v, ok := sysmon[r.eventID]; ok {
			return v
		}
	}
	a := strings.ToLower(r.action + " " + r.message)
	if v, ok := winAuth[r.eventID]; ok {
		return v
	}
	switch r.eventID {
	case "4688":
		return verdict{clsProcess, "Launch", 1, "Success"}
	case "4689":
		return verdict{clsProcess, "Terminate", 2, "Success"}
	case "5156":
		return verdict{clsNetwork, "Traffic", 6, "Success"}
	case "4697", "7045":
		return verdict{clsJob, "Create", 1, "Success"}
	}
	has := func(p string) bool { return regexp.MustCompile(p).MatchString(a) }
	switch {
	case r.source == "Linux Auth" || reAuth.MatchString(a):
		failed := has(`fail|invalid|denied|deny`)
		if has(`logoff|logout`) {
			return verdict{clsAuth, "Logoff", 2, ifs(failed, "Failure", "Success")}
		}
		return verdict{clsAuth, "Logon", 1, ifs(failed, "Failure", "Success")}
	case has(`sudo|privilege`):
		return verdict{clsAuth, "Authentication Ticket", 3, "Success"}
	case has(`process (create|exit|launch|start)`):
		if has(`exit`) {
			return verdict{clsProcess, "Terminate", 2, "Success"}
		}
		return verdict{clsProcess, "Launch", 1, "Success"}
	case has(`package install|service (install|restart)|cron|systemd|scheduled`):
		return verdict{clsJob, "Create", 1, "Success"}
	case has(`dns query`):
		return verdict{clsDNS, "Query", 1, "Success"}
	case has(`traffic|network connect|port scan|vpn|ddos|threat blocked`):
		if has(`scan|ddos|threat|ids alert`) {
			return verdict{clsFinding, "Create", 1, "Success"}
		}
		if has(`deny|block`) {
			return verdict{clsNetwork, "Deny", 2, "Success"}
		}
		return verdict{clsNetwork, "Allow", 1, "Success"}
	case has(`file (access|modif|creat|delet)`):
		return verdict{clsFile, "Read", 1, "Success"}
	case has(`audit log clear|log cleared`):
		return verdict{clsFinding, "Create", 1, "Success"}
	}
	return verdict{clsBase, "Unknown", 0, "Unknown"}
}

func ifs(c bool, a, b string) string {
	if c {
		return a
	}
	return b
}

func build(r record) map[string]any {
	v := classify(r)
	sev := severityID[strings.ToLower(r.severity)]
	out := map[string]any{
		"activity_id": v.id, "activity_name": v.activity,
		"category_uid": v.cls.CategoryUID, "category_name": v.cls.Category,
		"class_uid": v.cls.UID, "class_name": v.cls.Name,
		"type_uid": v.cls.UID*100 + v.id, "type_name": fmt.Sprintf("%s: %s", v.cls.Name, v.activity),
		"time": r.t.UnixMilli(), "time_iso": r.t.Format(time.RFC3339Nano),
		"severity_id": sev, "severity": severityName[sev],
		"status_id": statusID[v.status], "status": v.status,
		"message":  orStr(r.message, r.action),
		"metadata": map[string]any{"version": Version, "product": map[string]any{"name": "Tracewire", "vendor_name": "Tracewire"}, "log_name": r.source, "original_format": r.shape},
		"raw_data": r.raw,
		"unmapped": map[string]any{"source": r.source, "event_id": r.eventID},
	}
	obs := []map[string]string{}
	if r.user != "" {
		out["actor"] = map[string]any{"user": map[string]any{"name": r.user}}
		obs = append(obs, map[string]string{"name": "actor.user.name", "type": "User Name", "value": r.user})
	}
	if r.ip != "" || r.host != "" {
		ep := map[string]any{}
		if r.ip != "" {
			ep["ip"] = r.ip
			obs = append(obs, map[string]string{"name": "src_endpoint.ip", "type": "IP Address", "value": r.ip})
		}
		if r.host != "" {
			ep["hostname"] = r.host
		}
		out["src_endpoint"] = ep
	}
	if r.host != "" {
		out["device"] = map[string]any{"hostname": r.host}
		obs = append(obs, map[string]string{"name": "device.hostname", "type": "Hostname", "value": r.host})
	}
	if p := r.proc; p.any() {
		proc := map[string]any{}
		if p.pid != "" {
			n, _ := strconv.ParseUint(p.pid, 10, 64)
			proc["pid"] = n
		}
		if p.name != "" {
			proc["name"] = p.name
			obs = append(obs, map[string]string{"name": "process.name", "type": "Process Name", "value": p.name})
		}
		if p.cmd != "" {
			proc["cmd_line"] = p.cmd
		}
		if p.ppid != "" || p.parentName != "" {
			parent := map[string]any{}
			if p.ppid != "" {
				n, _ := strconv.ParseUint(p.ppid, 10, 64)
				parent["pid"] = n
			}
			if p.parentName != "" {
				parent["name"] = p.parentName
			}
			proc["parent_process"] = parent
		}
		out["process"] = proc
	}
	out["observables"] = obs
	return out
}

// Parse converts one raw log (text or a JSON object) to an OCSF event.
func Parse(input string, now time.Time) map[string]any { return build(flatten(input, now)) }

// FromEvent converts a stored Tracewire event.
func FromEvent(e *store.Event) map[string]any {
	r := record{shape: "tracewire_event", t: e.Time, source: e.Source, host: e.Host, message: e.Msg, action: e.Msg, severity: e.Level}
	if r.severity == "" {
		r.severity = "info"
	}
	f := e.Fields
	r.eventID = orStr(f["event_id"], f["EventID"])
	r.sysmon = strings.Contains(strings.ToLower(f["provider"]+f["channel"]), "sysmon")
	r.user = orStr(f["user"], orStr(f["username"], f["TargetUserName"]))
	r.ip = orStr(f["src_ip"], orStr(f["ip"], orStr(f["ioc.ip"], f["IpAddress"])))
	if r.source == "syslog" && (r.eventID == "" || r.eventID == "0") {
		r.eventID = f["program"]
		if strings.Contains(f["program"], "sshd") || strings.Contains(f["program"], "sudo") {
			r.source = "Linux Auth"
		}
	}
	r.proc = procInfo{pid: pidStr(orStr(f["pid"], f["ProcessId"])), ppid: pidStr(orStr(f["ppid"], f["ParentProcessId"])),
		name: orStr(f["process"], orStr(f["process_name"], orStr(f["Image"], f["image"]))), parentName: f["parent_process"],
		cmd: orStr(f["cmd"], orStr(f["cmdline"], f["command_line"]))}
	b, _ := json.Marshal(map[string]any{"time": e.Time, "source": e.Source, "host": e.Host, "level": e.Level, "msg": e.Msg, "fields": e.Fields})
	r.raw = string(b)
	return build(r)
}
