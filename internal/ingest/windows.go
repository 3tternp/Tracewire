package ingest

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/3tternp/tracewire/internal/importer"
	"github.com/3tternp/tracewire/internal/logparse"
	"github.com/3tternp/tracewire/internal/store"
)

// flatten turns nested JSON into dotted keys ("winlog.event_data.TargetUserName").
// Arrays and anything deeper than 6 levels are kept as JSON text.
func flatten(raw map[string]any) map[string]string {
	out := map[string]string{}
	var walk func(prefix string, v any, depth int)
	walk = func(prefix string, v any, depth int) {
		switch t := v.(type) {
		case map[string]any:
			if depth < 6 {
				for k, x := range t {
					key := k
					if prefix != "" {
						key = prefix + "." + k
					}
					walk(key, x, depth+1)
				}
				return
			}
		case nil:
			return
		case float64:
			if t == float64(int64(t)) {
				out[prefix] = strconv.FormatInt(int64(t), 10)
				return
			}
		}
		out[prefix] = toString(v)
	}
	for k, v := range raw {
		walk(k, v, 0)
	}
	return out
}

func pick(m map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(m[k]); v != "" {
			return v
		}
	}
	return ""
}

// eventFromJSON maps one JSON object to an event, recognising the shapes that
// Windows agents (Winlogbeat, NXLog, Sysmon via any shipper), journald exporters
// and Elastic-style shippers produce.
func eventFromJSON(raw map[string]any) store.Event {
	m := flatten(raw)
	switch {
	case isWindows(m):
		return windowsEvent(m)
	case m["__REALTIME_TIMESTAMP"] != "" || m["_HOSTNAME"] != "" && m["MESSAGE"] != "":
		return journaldEvent(m)
	}
	return genericEvent(m)
}

func isWindows(m map[string]string) bool {
	if m["winlog.event_id"] != "" || m["winlog.channel"] != "" || m["Event.System.EventID"] != "" || m["Event.System.EventID.#text"] != "" || m["Event.System.EventID.$"] != "" {
		return true
	}
	return m["EventID"] != "" && (m["Channel"] != "" || m["Computer"] != "" || m["SourceName"] != "" || m["ProviderName"] != "" || m["Hostname"] != "")
}

func windowsEvent(m map[string]string) store.Event {
	e := store.Event{Source: "windows", Fields: map[string]string{}}
	e.Host = pick(m, "winlog.computer_name", "Computer", "Hostname", "host.name", "Event.System.Computer", "computer_name")
	eid := pick(m, "winlog.event_id", "EventID", "Event.System.EventID", "Event.System.EventID.#text", "Event.System.EventID.$", "event.code")
	channel := pick(m, "winlog.channel", "Channel", "Event.System.Channel")
	provider := pick(m, "winlog.provider_name", "SourceName", "ProviderName", "Provider", "Event.System.Provider.@Name", "Event.System.Provider.Name")
	if t := pick(m, "@timestamp", "EventTime", "winlog.time_created", "TimeCreated", "Event.System.TimeCreated.@SystemTime", "time", "timestamp"); t != "" {
		if ts, ok := logparse.ParseTime(t, "auto", time.Now()); ok {
			e.Time = ts
		}
	}
	level := strings.ToLower(pick(m, "winlog.level", "log.level", "Severity", "LevelName", "level"))
	if level == "" {
		switch pick(m, "Level", "Event.System.Level", "winlog.opcode_level") {
		case "1":
			level = "critical"
		case "2":
			level = "error"
		case "3":
			level = "warning"
		case "4", "0":
			level = "information"
		case "5":
			level = "verbose"
		}
	}
	switch level {
	case "audit_failure":
		level = "warning"
	case "audit_success":
		level = "information"
	}
	e.Level = logparse.NormLevel(level)
	if e.Level == "verbose" {
		e.Level = "debug"
	}
	// event data: winlogbeat, NXLog, wevtutil and Sysmon all nest it differently
	data := map[string]string{}
	for k, v := range m {
		for _, p := range []string{"winlog.event_data.", "EventData.", "Event.EventData.", "event_data.", "winlog.user_data."} {
			if strings.HasPrefix(k, p) {
				data[strings.TrimPrefix(k, p)] = v
			}
		}
	}
	for k, v := range m {
		if k == "message" || k == "Message" || strings.HasPrefix(k, "winlog.") || strings.HasPrefix(k, "Event.") || strings.HasPrefix(k, "EventData.") {
			continue
		}
		e.Fields[k] = v
	}
	for k, v := range data {
		e.Fields[k] = v
	}
	for k, v := range m { // NXLog and friends put event data at the top level
		if _, ok := data[k]; !ok {
			data[k] = v
		}
	}
	e.Fields["event_id"], e.Fields["channel"], e.Fields["provider"] = eid, channel, provider
	if u := pick(data, "TargetUserName", "SubjectUserName", "User", "UserName"); u != "" {
		e.Fields["user"] = u
	} else if u := pick(m, "winlog.user.name", "user.name", "UserID"); u != "" {
		e.Fields["user"] = u
	}
	if ip := pick(data, "IpAddress", "SourceAddress", "SourceIp", "ClientAddress"); ip != "" && ip != "-" {
		e.Fields["src_ip"] = ip
	} else if ip := pick(m, "source.ip", "client.ip"); ip != "" {
		e.Fields["src_ip"] = ip
	}
	if ip := pick(data, "DestinationIp", "DestAddress"); ip != "" {
		e.Fields["dest_ip"] = ip
	}
	importer.WinProcess(e.Fields)
	e.Msg = pick(m, "message", "Message", "winlog.message")
	if e.Msg == "" {
		e.Msg = strings.TrimSpace(fmt.Sprintf("EventID %s %s", eid, provider))
		if u := e.Fields["user"]; u != "" {
			e.Msg += " user=" + u
		}
	}
	for k, v := range e.Fields {
		if v == "" {
			delete(e.Fields, k)
		}
	}
	return e
}

func journaldEvent(m map[string]string) store.Event {
	e := store.Event{Source: "journald", Host: m["_HOSTNAME"], Msg: m["MESSAGE"], Fields: map[string]string{}}
	if us, err := strconv.ParseInt(m["__REALTIME_TIMESTAMP"], 10, 64); err == nil {
		e.Time = time.UnixMicro(us).UTC()
	}
	if p, err := strconv.Atoi(m["PRIORITY"]); err == nil {
		e.Level = logparse.NormLevel(strconv.Itoa(p))
	}
	for k, v := range m {
		switch k {
		case "MESSAGE", "_HOSTNAME", "__REALTIME_TIMESTAMP", "PRIORITY":
		case "SYSLOG_IDENTIFIER":
			e.Fields["program"] = v
		case "_PID":
			e.Fields["pid"] = v
		case "_COMM":
			e.Fields["process"] = v
		case "_CMDLINE":
			e.Fields["cmd"] = v
		default:
			e.Fields[strings.ToLower(strings.TrimPrefix(k, "_"))] = v
		}
	}
	return e
}

func genericEvent(m map[string]string) store.Event {
	e := store.Event{Fields: map[string]string{}}
	for k, s := range m {
		switch k {
		case "time", "timestamp", "@timestamp":
			if t, err := time.Parse(time.RFC3339, s); err == nil {
				e.Time = t.UTC()
			} else if t, ok := logparse.ParseTime(s, "auto", time.Now()); ok {
				e.Time = t
			}
		case "source":
			e.Source = s
		case "host", "hostname", "host.name":
			if e.Host == "" || k != "host.name" {
				e.Host = s
			}
		case "level", "severity", "log.level":
			if e.Level == "" || k == "level" {
				e.Level = strings.ToLower(s)
			}
		case "msg", "message":
			if e.Msg == "" || k == "msg" {
				e.Msg = s
			}
		default:
			e.Fields[k] = s
		}
	}
	if e.Source == "" {
		e.Source = "http"
	}
	return e
}
