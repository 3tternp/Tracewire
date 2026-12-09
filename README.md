# Tracewire

A lightweight, single-binary SIEM: ingest logs, detect threats, hunt through events.
Go standard library only, no database, no external services.

## Quick start

```bash
go build -o tracewire ./cmd/tracewire
TRACEWIRE_KEY=changeme ./tracewire -addr :8080 -syslog :5514
# open http://localhost:8080 and paste the key into the header box
```

Flags: `-addr`, `-data` (event storage dir), `-rules` (rule dir), `-syslog` (UDP addr), `-retention-days`.

## Ingest

```bash
# JSON or NDJSON. Unknown keys become searchable fields.
curl -XPOST localhost:8080/api/ingest -H 'X-API-Key: changeme' \
  -d '{"msg":"Failed login for admin","host":"web-1","src_ip":"9.9.9.9"}'

# Syslog (RFC 3164)
logger -n 127.0.0.1 -P 5514 -d "Failed login for root"
```

## Hunt language

```
host=web-1 AND level!=info AND msg~"failed login"
source=auth OR src_ip=10.0.0.9
```

`=` exact, `!=` not equal, `~` case-insensitive substring, `!~` negated substring.
`AND` binds tighter than `OR`. A bare word searches `msg`.

## Detection rules

JSON files in `rules.d/`. A rule is a hunt query plus an optional sliding-window threshold:

```json
{"id":"auth-bruteforce","name":"Repeated failed logins","severity":"high",
 "query":"msg~\"failed login\"","threshold":5,"window_sec":60,"group_by":"src_ip"}
```

Fires when 5 matching events share one `src_ip` within 60 seconds, then stays quiet for that
window. Without `threshold`, every match fires.

## API

| Method | Path | Purpose |
|--------|------|---------|
| POST | `/api/ingest` | JSON / NDJSON events |
| GET | `/api/search?q=&limit=&since_min=` | Hunt |
| GET | `/api/alerts` | Alerts, newest first |
| POST | `/api/alerts/{id}/status` | `open` / `ack` / `closed` |
| GET | `/api/rules` | Loaded rules |
| GET | `/healthz` | Liveness |

All but `/healthz` need `X-API-Key` when `TRACEWIRE_KEY` is set.

## Design

- **Store:** append-only day-segmented JSONL, mirrored in memory; retention drops whole segments.
- **Detection:** streaming evaluation on ingest, per-(rule, group) sliding windows.
- **UI:** one embedded HTML file, no build step.

## Development

```bash
go vet ./... && go test ./...
```

## License

MIT
