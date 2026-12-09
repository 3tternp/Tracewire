<p align="center"><img src="docs/logo.svg" width="72" alt="Tracewire logo"></p>
<h1 align="center">Tracewire</h1>

A lightweight SIEM: ingest logs, import offline logs, enrich with 300+ open OSINT sources, pull logs
from SMB shares, detect threats, hunt through events. One Go binary (only third-party dependency:
`go-smb2`) on top of two ClickHouse databases, with Keycloak (on Postgres) for sign-in.

## Architecture

| Component | Holds |
|-----------|-------|
| **ClickHouse DB 1: `tracewire_logs`** | The log store: `events` only (MergeTree, daily partitions, TTL on ingestion time) |
| **ClickHouse DB 2: `tracewire_platform`** | Everything else: alerts, detection rules, user profiles, API keys (hashed), audit log, ingest journal |
| **Keycloak + Postgres** | Identity: users, passwords, MFA, roles. Postgres is used by Keycloak and nothing else |
| **Tracewire** | HTTP API + UI, syslog, SMB/folder watchers, detection engine (sliding windows in memory), intel index (feed files on disk) |

No JSONL files, no local data directory. Tracewire is an OIDC *resource server*: it validates Keycloak
JWTs (signature via JWKS, `iss`, `exp`/`nbf`, `aud` or `azp` = client id, algorithm whitelist) and never sees passwords.

## Quick start

```bash
cp .env.example .env            # change every password
docker compose up -d --build
# Keycloak admin console: http://localhost:8081 (realm "tracewire"): create users, grant realm roles
# tracewire-viewer | tracewire-analyst | tracewire-admin. Then sign in at http://localhost:8080
```

Without Docker, point it at any ClickHouse:

```bash
go build -o tracewire ./cmd/tracewire
CLICKHOUSE_URL=http://localhost:8123 TRACEWIRE_KEY=changeme ./tracewire -addr :8080 -syslog :5514
```

With neither `KEYCLOAK_ISSUER` nor `TRACEWIRE_KEY` set the API starts open and logs a warning (dev only).

### Configuration

| Env / flag | Default | |
|------------|---------|--|
| `CLICKHOUSE_URL` / `-clickhouse` | `http://localhost:8123` | ClickHouse HTTP endpoint |
| `CLICKHOUSE_USER`, `CLICKHOUSE_PASSWORD` | `default`, | credentials |
| `TRACEWIRE_LOGS_DB` / `-logs-db` | `tracewire_logs` | log store database |
| `TRACEWIRE_PLATFORM_DB` / `-platform-db` | `tracewire_platform` | users/platform database |
| `-retention-days` | 30 | event TTL, counted from **ingestion** time (so importing old logs does not delete them instantly) |
| `KEYCLOAK_ISSUER` | | exact token issuer, e.g. `https://sso.example.com/realms/tracewire` |
| `KEYCLOAK_DISCOVERY_URL` | issuer | internal URL to fetch OIDC discovery/JWKS from, if different |
| `KEYCLOAK_CLIENT_ID` | `tracewire` | public PKCE client the UI logs in with |
| `TRACEWIRE_KEY` | | bootstrap admin API key |
| `-rules` | `./rules.d` | seed rules, loaded into the platform DB only when it has none |

Other flags: `-addr`, `-syslog`, `-intel`, `-intel-sync 6h`.

### Roles

| Role | Can |
|------|-----|
| `tracewire-viewer` | search, alerts, rules, intel lookups |
| `tracewire-analyst` | viewer + ingest, import, change alert status, run API lookups |
| `tracewire-admin` | analyst + edit rules, manage API keys, list users, read audit log, sync feeds |

A Keycloak account without one of these roles gets `403`. Machine clients use API keys
(`X-API-Key`; created by an admin at `POST /api/keys` with role `ingest|viewer|analyst|admin`; the secret is shown once and only its SHA-256 is stored).
Every write (alert status, rule change, key create/revoke, import, feed sync, first login) lands in the audit log.

### Deployment status

Verified here: all Go tests; the store and platform against a real ClickHouse server; OIDC validation against a
fake issuer (including forged/`alg:none`/foreign-client tokens); an end-to-end import, search, key and audit run.
**Also run against the real stack** (`docker compose up` with ClickHouse 25.8, Postgres 17 and Keycloak 26.0): the Keycloak realm
import, the browser sign-in (authorization code + PKCE) landing on the Explorer as an `admin`, an authenticated Quick Analyze
upload whose events, user record and audit entries then appeared in `tracewire_logs` / `tracewire_platform`, and 401s for a
missing or forged token. Differences from a normal host, none of which affect the config: the `clickhouse` file-descriptor
`ulimits` had to be lowered for the test sandbox, and the realm ships with roles but **no users**, so create one in Keycloak
and give them a `tracewire-*` role. Adjust the realm redirect URIs (`deploy/keycloak/tracewire-realm.json`) and
`KEYCLOAK_PUBLIC_URL` for your host names. Not tested: production TLS in front of Keycloak, or the multi-arch image from CI.

## Features

| Area | What you get |
|------|--------------|
| <img src="docs/icons/explorer.svg" width="20" alt=""> **Event Explorer** | Hunt-language search, a time histogram, field facets (click a value to filter), per-event field view, one-click OCSF view, live mode |
| <img src="docs/icons/kql.svg" width="20" alt=""> **KQL** | Kusto-style queries (`where`, `project`, `order by`, `take`, `top`, `summarize`, `count`, `distinct`, `bin(time, 5m)`), saved/shared queries, built-in samples |
| <img src="docs/icons/rules.svg" width="20" alt=""> **Correlation** | Multi-step rules: "3+ failed logins, then a success, from the same `src_ip`, within 5 minutes" |
| <img src="docs/icons/dashboards.svg" width="20" alt=""> **Dashboards** | Widgets are KQL queries shown as stat, bar, pie, time series or table; templates; private or shared; auto-refresh |
| <img src="docs/icons/ocsf.svg" width="20" alt=""> **OCSF parser** | Raw syslog / CEF / Windows event JSON / journald / generic JSON, or a stored event, mapped to OCSF classes with observables |
| <img src="docs/icons/admin.svg" width="20" alt=""> **Teams** | Teams and membership (admin), alongside Keycloak-managed identity |
| <img src="docs/icons/intel.svg" width="20" alt=""> **Threat intel** | 300+ OSINT sources: feeds matched offline, live API lookups, pivot links |
| <img src="docs/icons/parsers.svg" width="20" alt=""> **Ingestion** | JSON/NDJSON, raw lines, syslog UDP and TCP, a no-code [Parser Builder](#live-multi-source-ingest-and-the-parser-builder), offline file import (11 formats), SMB share / folder watching with delete-after-ingest |

Not included, on purpose: SOAR playbooks and UEBA risk scoring.

### Screenshots

| | |
|---|---|
| <img src="docs/icons/analyze.svg" width="18" alt=""> **Quick Analyze**: drop a log, get the type, parse, OCSF classes and OSINT verdicts<br><img src="docs/ui-analyze.png" alt="Quick Analyze"> | <img src="docs/icons/explorer.svg" width="18" alt=""> **Event Explorer**: live Windows, Linux, firewall and database lines<br><img src="docs/ui-explorer.png" alt="Event Explorer"> |
| <img src="docs/icons/dashboards.svg" width="18" alt=""> **Dashboards**<br><img src="docs/ui-dashboards.png" alt="Dashboards"> | <img src="docs/icons/parsers.svg" width="18" alt=""> **Parser Builder**: onboard an unknown format with no code and no restart<br><img src="docs/parser-builder.png" alt="Parser Builder"> |
| <img src="docs/icons/chains.svg" width="18" alt=""> **Attack Chains**<br><img src="docs/attack-chains.png" alt="Attack Chains"> | <img src="docs/icons/kql.svg" width="18" alt=""> **KQL**<br><img src="docs/ui-kql.png" alt="KQL"> |
| <img src="docs/icons/rules.svg" width="18" alt=""> **Rules & Correlation**<br><img src="docs/ui-rules.png" alt="Rules and correlation"> | <img src="docs/icons/alerts.svg" width="18" alt=""> **Alerts**<br><img src="docs/ui-alerts.png" alt="Alerts"> |
| <img src="docs/icons/ocsf.svg" width="18" alt=""> **OCSF Parser**<br><img src="docs/ui-ocsf.png" alt="OCSF parser"> | <img src="docs/icons/intel.svg" width="18" alt=""> **Threat Intel**<br><img src="docs/ui-intel.png" alt="Threat intel"> |

Sign-in goes through Keycloak (OIDC with PKCE):

<img src="docs/keycloak-login.png" width="720" alt="Signed in through Keycloak">


### KQL

```
events
| where level in ("error","crit") and time > ago(1h) and msg contains "failed"
| summarize count() by host, bin(time, 10m)
| order by count_ desc
| take 20
```

Operators: `== != =~ !~ contains !contains has startswith endswith in !in in~ has_any matches regex < <= > >=`,
combined with `and`, `or`, `not`, parentheses. Fields `timestamp`, `computer`, `message`, `severity` are aliases for
`time`, `host`, `msg`, `level`. `has` matches a whole token, case-insensitively (`msg has "fail"` does not match
"failed"; use `contains` for substrings). `where`, `order by`, `take`/`top` and `summarize` (including ordering and limiting of
its groups) all run inside ClickHouse, so they are exact however many events match. An un-ordered event query returns the
newest events up to 10,000 for `project`; displayed rows are capped at 5,000 and the result says when it is truncated.
`where` must come before `summarize`/`project`/`order`/`take`.

### Docker image
Every push to `main` publishes a multi-arch image (amd64, arm64) to GitHub Container Registry via `.github/workflows/docker.yml`:

```bash
docker pull ghcr.io/3tternp/tracewire:latest
docker run --rm -p 8080:8080 -e CLICKHOUSE_URL=http://clickhouse:8123 ghcr.io/3tternp/tracewire:latest
```

The first publish creates the package as private; make it public under the repository's Packages settings if others should pull it. To build locally: `docker build -t tracewire .` (the base images can be redirected with `--build-arg NODE_IMAGE=… GO_IMAGE=… RUN_IMAGE=…`, e.g. to a registry mirror).

### Quick Analyze
Drop an offline log on the Quick Analyze page (`POST /api/analyze`) and one request detects the format, parses and stores it, runs the detection rules, and returns a dashboard: log types, OCSF classes, timeline, top hosts/users/IPs, alerts raised by the file, process chains, and an OSINT verdict for every public indicator (IPs, domains, hashes, URLs, CVEs). Verdicts come from the loaded threat feeds; the most frequent indicators are also sent to every API source that needs no key or has its key set, and analyst pivot links are listed for the rest. Lookups that cannot reach their source are reported, not hidden. `docs/samples/sysmon-attack.xml` is a sample to try.

### Attack chains
The Attack Chains page rebuilds process execution trees from `pid`, `ppid`, `process`, `cmd`, `user` event fields (`GET /api/chains?since_min=&alerted=1&q=`). Trees are per host, alerts are pinned to the process whose events triggered them, and the most severe chains rank first.

### Correlation rules

A rule with `steps` (2 to 6) instead of a `query`:

```json
{"id":"bf-then-ok","name":"Brute force then success","severity":"critical","group_by":"src_ip","window_sec":300,
 "steps":[{"name":"failures","query":"msg~\"failed login\"","min":3},{"name":"success","query":"msg~\"accepted\""}]}
```

Steps must complete in order for events sharing the same `group_by` value inside the window; events lacking that field are ignored.
Create them under **Rules & Correlation** or with `PUT /api/rules/{id}` (admin).

## Ingest

```bash
# JSON or NDJSON. Unknown keys become searchable fields.
curl -XPOST localhost:8080/api/ingest -H 'X-API-Key: changeme' \
  -d '{"msg":"Failed login for admin","host":"web-1","src_ip":"9.9.9.9"}'

# Syslog (RFC 3164)
logger -n 127.0.0.1 -P 5514 -d "Failed login for root"
```

## Live multi-source ingest and the Parser Builder

Start with `-syslog :5514` (UDP) and/or `-syslog-tcp :5514` (TCP: newline or RFC 6587 octet-counted frames). Every line goes through one pipeline, in this order:

1. JSON objects: Windows agents (Winlogbeat, NXLog, Sysmon, wevtutil), journald, ECS
2. Your saved parsers, then the built-ins: Linux auditd, Cisco ASA, PostgreSQL, MySQL/MariaDB, SQL Server, and key=value firewalls (FortiGate, iptables, pfSense...). They match bare lines and payloads wrapped in a syslog header
3. Auto-detected formats (syslog, CEF, LEEF, Apache...), then a plain syslog/raw fallback, so no line is ever dropped

`POST /api/ingest/raw?channel=name` accepts raw text lines from any shipper. `GET /api/live` shows listeners and per-channel counts; each stored event records the matching parser in its `via` field.

![Parser Builder](docs/parser-builder.png)

**Onboarding an unknown format (no code, no restart):** open *Parser Builder*, paste sample lines, click (or shift-click) the tokens that are the time, host, user, IP, message..., name them, check the live preview and match rate, and *Save & activate*. The parser is stored in the platform DB and hot-swapped atomically; the very next line is parsed with it. Patterns are RE2 (linear time), so a user-supplied regex cannot cause ReDoS.

## Offline log import

Upload files from the **Import** tab (drag and drop), `POST /api/import`, or the CLI (writes straight
into ClickHouse; same `CLICKHOUSE_*` settings as the server):

```bash
tracewire import auth.log access.log fw.cef cloudtrail.json.gz export.csv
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
3. the events were flushed to ClickHouse and a journal record was written there,
4. it had not been modified for `-watch-min-age` (so half-copied files are skipped).

Temp-looking names (`.part`, `.tmp`, `~$...`, dotfiles) and symlinks are ignored; paths cannot escape
the share root. The `ingest_journal` table (platform DB, `GET /api/journal`) records every file (name, size, SHA-256, event count,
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

Rules live in the platform DB (seeded from `rules.d/`, editable by admins via `PUT /api/rules/{id}`). A rule is a hunt query plus an optional sliding-window threshold:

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
| GET | `/api/explore/histogram`, `/facets?fields=`, `/fields` | Explorer data (`q`, `since_min`) |
| POST | `/api/kql/run` | `{"query": "..."}` |
| GET | `/api/kql/samples` | Built-in sample queries |
| GET/POST/PUT/DELETE | `/api/kql/queries[/{id}]` | Saved queries (private to the owner unless `shared`) |
| GET/POST/PUT/DELETE | `/api/dashboards[/{id}]`, GET `/api/dashboard-templates` | Dashboards |
| POST | `/api/ocsf/parse` | `{"text": "..."}` or `{"events": [...]}`; GET `/api/ocsf/classes` |
| GET/POST/DELETE | `/api/teams[/{id}]`, GET `/api/teams/{id}/members`, PUT `/api/users/{sub}/team` | Teams (writes: admin) |
| GET | `/api/alerts` | Alerts, newest first |
| POST | `/api/alerts/{id}/status` | `open` / `ack` / `closed` |
| GET | `/api/rules` | Loaded rules |
| PUT/DELETE | `/api/rules/{id}` | admin: create/replace (validated) / delete a rule |
| GET | `/api/me`, `/api/config` | caller identity / public login config |
| GET/POST/DELETE | `/api/keys[/{id}]` | admin: API keys |
| GET | `/api/users`, `/api/audit`, `/api/journal` | admin: users seen, audit log; ingest journal |
| GET | `/healthz` | Liveness (checks ClickHouse) |

All but `/healthz` and `/api/config` need `Authorization: Bearer <Keycloak token>` or `X-API-Key` (unless the API is in open dev mode).

## Design

- **Log store:** ClickHouse `events`; hunt queries compile to parameterised SQL (checked against the in-memory matcher by a differential test).
- **Detection:** streaming evaluation on ingest, per-(rule, group) sliding windows.
- **Import:** content-sniffing format detection, per-format parsers, batched inserts.
- **Intel:** embedded catalogue, per-feed TSV cache reloaded at start, in-memory index (exact + CIDR + parent domain).
- **Alerts** are persisted in the platform DB (ReplacingMergeTree) and reloaded at start.
- **UI:** React 19 + Vite + Recharts (`web/app`), built into `web/static` and embedded in the binary. The build output is committed so `go build` needs no Node; `make ui` rebuilds it. `npm run dev` in `web/app` serves it with hot reload against a server on :8080.

## Development

```bash
go vet ./... && go test ./...
(cd web/app && npm test)
# add the ClickHouse-backed tests:
TRACEWIRE_TEST_CH=http://127.0.0.1:8123 go test ./internal/store ./internal/platform
```

## License

MIT
