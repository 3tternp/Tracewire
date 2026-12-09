# Tracewire

A lightweight, single-binary SIEM: ingest logs, import offline logs, enrich with 300+ open OSINT
sources, pull logs from SMB shares, detect threats, hunt through events. No database; the only
third-party dependency is `go-smb2` for the native SMB client.

## Quick start

```bash
go build -o tracewire ./cmd/tracewire
TRACEWIRE_KEY=changeme ./tracewire -addr :8080 -syslog :5514
# open http://localhost:8080 and paste the key into the header box
```

Flags: `-addr`, `-data` (event storage dir), `-rules` (rule dir), `-syslog` (UDP addr), `-retention-days`,
`-intel` (feed directory), `-intel-sync 6h` (auto re-sync feeds).

## Ingest

```bash
# JSON or NDJSON. Unknown keys become searchable fields.
curl -XPOST localhost:8080/api/ingest -H 'X-API-Key: changeme' \
  -d '{"msg":"Failed login for admin","host":"web-1","src_ip":"9.9.9.9"}'

# Syslog (RFC 3164)
logger -n 127.0.0.1 -P 5514 -d "Failed login for root"
```

## Offline log import

Upload files from the **Import** tab (drag and drop), `POST /api/import`, or the CLI (stop the
server first; the CLI writes straight into the data directory):

```bash
tracewire import -data ./data auth.log access.log fw.cef cloudtrail.json.gz export.csv
curl -XPOST 'localhost:8080/api/import?format=auto' -H 'X-API-Key: changeme' \
  -F file=@auth.log -F file=@siem-export.zip
```

The format is auto-detected per file (override with `-format` / `?format=`). Imported events keep
their original timestamps, are stored in time order, enriched, and run through the detection rules
(`detect=false` / `-no-detect` to skip). Each event records `import.file` and `import.format`.

| Format | Notes |
|--------|-------|
| `ndjson` | JSON lines, JSON arrays; nested keys flattened (`user.id`) |
| `suricata` | EVE JSON (detected inside ndjson by `event_type` + `src_ip`) |
| `cloudtrail` | AWS CloudTrail `{"Records":[...]}` |
| `cef`, `leef` | ArcSight CEF, IBM QRadar LEEF, with or without a syslog prefix |
| `syslog` | RFC 3164 / 5424, auth.log, messages; `-year` for lines without one |
| `apache` | Apache/nginx combined access logs |
| `winxml` | Windows Event XML (`wevtutil qe Security /f:xml`, Sysmon exports) |
| `zeek` | Zeek TSV logs (`conn.log`, `dns.log`, ...) |
| `csv` | Header row; time, host, level and message columns are auto-mapped |
| `text` | One event per line |

`.gz` and `.zip` archives are unwrapped. Binary `.evtx` is not parsed directly: export it with
`wevtutil` or `Get-WinEvent | Export-Csv` first.

## Ingest from an SMB share (files are removed after ingestion)

Point Tracewire at a share where systems drop logs. It polls, ingests each file through the same
pipeline as offline imports (auto-detect, parse, **enrich**, detect), then **removes the file from the
share**.

```bash
export TRACEWIRE_SMB_PASSWORD='...'          # never put the password in the URL or a flag
tracewire -smb 'smb://CORP;svc-siem@fileserver/logs/incoming' -watch-interval 30s

# a mounted share or a Windows UNC path works too (no SMB client needed):
tracewire -watch /mnt/logdrop
tracewire -watch '\\fileserver\logs\incoming'

# one scan and exit (cron / scheduled task):
tracewire drain -smb 'smb://svc-siem@fileserver/logs/incoming'
```

`-smb` and `-watch` are repeatable. Other flags: `-smb-user`, `-smb-domain`, `-watch-min-age 15s`,
`-watch-pattern '*.log,*.gz'`, `-watch-flat`, `-watch-max-mb`, `-watch-no-detect`, and
**`-watch-keep`** to ingest without deleting. The Import tab shows each watcher's counters and recent
activity (`GET /api/watch`).

**When a file is removed.** A file is deleted only after all of these hold; otherwise it stays on the
share and is retried every 5 minutes:

1. it parsed without error and produced at least one event (empty or unparseable files are never deleted),
2. every byte was read and the size matched the directory listing (a file that grew mid-read is kept),
3. the events were flushed to disk (`fsync`) and an audit record was written,
4. it had not been modified for `-watch-min-age` (so half-copied files are skipped).

Temp-looking names (`.part`, `.tmp`, `~$...`, dotfiles) and symlinks are ignored; paths cannot escape
the share root. `data/ingest-journal.jsonl` records every file (name, size, SHA-256, event count,
formats, deleted or not), so a deleted source can still be accounted for. If a delete is refused
(permissions), the file is ingested once and never again, even across restarts. Each event carries
`import.file` and `import.origin` (the share). Use a share account with *read + delete* only on the
drop folder.

## Threat-intel enrichment (315 sources)

`tracewire intel list` prints the catalogue (`internal/intel/catalog.json`). It has three kinds of source:

| Kind | Count | What Tracewire does with it |
|------|------:|-----------------------------|
| `feed` | 93 | Downloads the bulk list (`intel sync`) and matches it **offline** against every event |
| `api` | 62 | Runs a live lookup on demand (`intel lookup -run`, UI "Run API lookups"). Keyless ones just run; keyed ones read the key from an env var such as `VT_API_KEY`, `OTX_API_KEY`, `ABUSEIPDB_API_KEY`, `SHODAN_API_KEY` and are skipped if it is unset |
| `pivot` | 160 | Builds a ready-to-click analyst link (VirusTotal, Shodan, urlscan, MalwareBazaar, NVD, ...) for any indicator; never fetched by Tracewire |

```bash
tracewire intel sync                  # download all feeds into ./intel (or: sync abusech-feodo-recommended ...)
tracewire intel lookup 203.0.113.50   # local feed hits + pivot links; add -run for live API lookups
```

Every ingested or imported event has its IPs, domains, URLs, hashes, emails and CVEs extracted into
`ioc.*` fields. Indicators found in a synced feed (private IPs excluded; subdomains match a listed
parent domain; IPs match CIDR blocks) add `ti.hit=true`, `ti.sources`, `ti.iocs` and `ti.count`, so
they are searchable (`ti.hit=true AND host=web-1`) and usable in rules. `rules.d/threat-intel.json`
ships two (any hit, and 3+ hits from one host in 5 minutes).

**About the catalogue:** URLs are curated from public documentation but cannot be guaranteed to stay
live. `intel sync` reports each feed as `ok` or `FAIL` with the reason, so dead or moved feeds are
visible. Some sources have their own terms (free for non-commercial use, rate limits, attribution);
check them before relying on a source. Edit `catalog.json` to add, remove or fix entries.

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
| POST | `/api/import` | Offline log files (multipart or raw), `?format=&source=&host=&year=&detect=` |
| GET | `/api/intel/sources` | Catalogue + summary (`?kind=&ioc=&q=`) |
| GET | `/api/intel/lookup?ioc=` | Local feed hits, pivot links, runnable APIs |
| POST | `/api/intel/lookup/run?ioc=` | Execute ready API sources |
| POST/GET | `/api/intel/sync` | Start / inspect a feed sync |
| GET | `/api/search?q=&limit=&since_min=` | Hunt |
| GET | `/api/alerts` | Alerts, newest first |
| POST | `/api/alerts/{id}/status` | `open` / `ack` / `closed` |
| GET | `/api/rules` | Loaded rules |
| GET | `/healthz` | Liveness |

All but `/healthz` need `X-API-Key` when `TRACEWIRE_KEY` is set.

## Design

- **Store:** append-only day-segmented JSONL, mirrored in memory; retention drops whole segments.
- **Detection:** streaming evaluation on ingest, per-(rule, group) sliding windows.
- **Import:** content-sniffing format detection, per-format parsers, batch time-sorted storage.
- **Intel:** embedded catalogue, per-feed TSV cache reloaded at start, in-memory index (exact + CIDR + parent domain).
- **Alerts** persist to `data/alerts.jsonl` and survive restarts.
- **UI:** one embedded HTML file, no build step.

## Development

```bash
go vet ./... && go test ./...
```

## License

MIT
