// Command tracewire runs the SIEM: HTTP API + UI, optional syslog UDP listener.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/3tternp/tracewire/internal/api"
	"github.com/3tternp/tracewire/internal/auth"
	"github.com/3tternp/tracewire/internal/chdb"
	"github.com/3tternp/tracewire/internal/importer"
	"github.com/3tternp/tracewire/internal/ingest"
	"github.com/3tternp/tracewire/internal/intel"
	"github.com/3tternp/tracewire/internal/platform"
	"github.com/3tternp/tracewire/internal/rules"
	"github.com/3tternp/tracewire/internal/store"
	"github.com/3tternp/tracewire/internal/watcher"
	"github.com/3tternp/tracewire/web"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "import":
			cmdImport(os.Args[2:])
			return
		case "intel":
			cmdIntel(os.Args[2:])
			return
		case "drain":
			cmdDrain(os.Args[2:])
			return
		case "serve":
			os.Args = append(os.Args[:1], os.Args[2:]...)
		}
	}
	serve()
}

func serve() {
	addr := flag.String("addr", ":8080", "HTTP listen address")
	syslogAddr := flag.String("syslog", "", "UDP syslog listen address, e.g. :5514 (disabled if empty)")
	syslogTCP := flag.String("syslog-tcp", "", "TCP syslog listen address (newline or RFC 6587 octet-counted frames), e.g. :5514")
	intelDir := flag.String("intel", "./intel", "directory for synced threat-intel feeds")
	syncEvery := flag.Duration("intel-sync", 0, "re-sync feeds on this interval, e.g. 6h (0 = manual only)")
	bf := addBackendFlags(flag.CommandLine)
	wf := addWatchFlags(flag.CommandLine)
	flag.Parse()

	be := bf.open()
	defer be.Close()
	st, eng := be.Logs, be.Eng
	eng.OnAlert = func(a *rules.Alert) {
		log.Printf("ALERT %s [%s] %s group=%q hits=%d", a.ID, a.Severity, a.Name, a.Group, a.Count)
	}

	cat, err := intel.LoadCatalog()
	if err != nil {
		log.Fatalf("load intel catalogue: %v", err)
	}
	idx := intel.NewIndex()
	if n, err := idx.LoadDir(*intelDir); err != nil {
		log.Printf("intel: load %s: %v", *intelDir, err)
	} else if n > 0 {
		log.Printf("intel: loaded %d indicators from %s", n, *intelDir)
	}
	sy := &intel.Syncer{Dir: *intelDir, Index: idx}

	srv := &api.Server{Store: st, Engine: eng, Platform: be.Plat, BootstrapKey: os.Getenv("TRACEWIRE_KEY"), UI: web.FS(), Catalog: cat, Index: idx, Syncer: sy}
	srv.OIDC, srv.UIClientID = oidcFromEnv()
	if srv.OIDC == nil && srv.BootstrapKey == "" {
		srv.OpenDev = true
		log.Println("WARNING: neither KEYCLOAK_ISSUER nor TRACEWIRE_KEY is set; the API is OPEN (dev mode). Do not expose this.")
	}

	for _, wcfg := range wf.build(srv, be.Plat) {
		w, err := watcher.New(wcfg)
		if err != nil {
			log.Fatalf("watcher: %v", err)
		}
		srv.Watchers = append(srv.Watchers, w)
		go w.Run(context.Background())
		log.Printf("watching %s every %s (delete after ingest: %v)", wcfg.Label, wcfg.Interval, wcfg.Delete)
	}

	if err := srv.ReloadParsers(); err != nil {
		log.Printf("parsers: load saved parsers: %v", err)
	}
	logLine := func(channel string) func(string) {
		return func(line string) {
			if err := srv.IngestLine(line, channel); err != nil {
				log.Printf("%s store: %v", channel, err)
			}
		}
	}
	if *syslogAddr != "" {
		pc, err := net.ListenPacket("udp", *syslogAddr)
		if err != nil {
			log.Fatalf("syslog listen: %v", err)
		}
		srv.Pipe().RegisterListener(ingest.ListenerInfo{Name: "syslog-udp", Proto: "udp", Addr: *syslogAddr})
		go ingest.ServeUDP(pc, logLine("syslog-udp"))
		log.Printf("syslog UDP on %s", *syslogAddr)
	}
	if *syslogTCP != "" {
		ln, err := net.Listen("tcp", *syslogTCP)
		if err != nil {
			log.Fatalf("syslog tcp listen: %v", err)
		}
		srv.Pipe().RegisterListener(ingest.ListenerInfo{Name: "syslog-tcp", Proto: "tcp", Addr: *syslogTCP})
		go ingest.ServeTCP(ln, logLine("syslog-tcp"))
		log.Printf("syslog TCP on %s", *syslogTCP)
	}

	if *syncEvery > 0 {
		go func() {
			for {
				res := sy.Sync(context.Background(), cat.Filter(intel.KindFeed, "", ""))
				ok := 0
				for _, r := range res {
					if r.OK {
						ok++
					}
				}
				log.Printf("intel sync: %d/%d feeds ok, %d indicators", ok, len(res), idx.Size())
				time.Sleep(*syncEvery)
			}
		}()
	}

	n, _ := st.Count(context.Background())
	log.Printf("tracewire listening on %s (%d events, %d rules, auth: oidc=%v key=%v)", *addr, n, len(eng.Rules()), srv.OIDC != nil, srv.BootstrapKey != "")
	log.Fatal((&http.Server{Addr: *addr, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}).ListenAndServe())
}

// cmdImport loads log files straight into ClickHouse (also possible against a running server via POST /api/import).
func cmdImport(args []string) {
	fs := flag.NewFlagSet("import", flag.ExitOnError)
	bf := addBackendFlags(fs)
	intelDir := fs.String("intel", "./intel", "synced threat-intel feeds (enrichment)")
	format := fs.String("format", "auto", "one of: "+strings.Join(importer.Formats, ", "))
	source := fs.String("source", "", "override the event source label")
	host := fs.String("host", "", "default host for records without one")
	year := fs.Int("year", 0, "year for syslog lines without one (default current)")
	noDetect := fs.Bool("no-detect", false, "store only; do not run detection rules")
	fs.Parse(args)
	if fs.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: tracewire import [flags] FILE...")
		os.Exit(2)
	}
	be := bf.open()
	defer be.Close()
	st, eng := be.Logs, be.Eng
	idx := intel.NewIndex()
	idx.LoadDir(*intelDir)
	srv := &api.Server{Store: st, Engine: eng, Index: idx, Platform: be.Plat}
	var batch []store.Event
	flush := func() {
		if err := srv.ProcessBatch(batch, !*noDetect); err != nil {
			log.Fatalf("store: %v", err)
		}
		batch = batch[:0]
	}
	for _, p := range fs.Args() {
		f, err := os.Open(p)
		if err != nil {
			log.Printf("%s: %v", p, err)
			continue
		}
		for _, r := range importer.File(filepath.Base(p), f, importer.Options{Format: *format, Source: *source, Host: *host, Year: *year}, func(e store.Event) {
			batch = append(batch, e)
			if len(batch) >= 5000 {
				flush()
			}
		}) {
			msg := ""
			if r.Error != "" {
				msg = " ERROR: " + r.Error
			}
			fmt.Printf("%-40s format=%-10s lines=%-8d events=%-8d skipped=%d%s\n", r.File, r.Format, r.Lines, r.Events, r.Skipped, msg)
		}
		flush()
		f.Close()
	}
	fmt.Printf("alerts raised: %d\n", eng.AlertCount())
}

// cmdIntel handles `intel list|sync|lookup`.
func cmdIntel(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: tracewire intel list [kind] | sync [-intel dir] [id...] | lookup [-run] IOC")
		os.Exit(2)
	}
	cat, err := intel.LoadCatalog()
	if err != nil {
		log.Fatal(err)
	}
	switch args[0] {
	case "list":
		kind := ""
		if len(args) > 1 {
			kind = args[1]
		}
		sum := cat.Summary()
		fmt.Printf("%d sources  %v\n\n", sum.Total, sum.ByKind)
		for _, s := range cat.Filter(kind, "", "") {
			key := ""
			if s.KeyRequired() {
				key = " [key:" + s.Auth.Env + "]"
			}
			fmt.Printf("%-6s %-34s %-18s %s%s\n", s.Kind, s.ID, strings.Join(s.IOCs, ","), s.Name, key)
		}
	case "sync":
		fs := flag.NewFlagSet("sync", flag.ExitOnError)
		dir := fs.String("intel", "./intel", "feed directory")
		par := fs.Int("parallel", 6, "concurrent downloads")
		fs.Parse(args[1:])
		want := map[string]bool{}
		for _, id := range fs.Args() {
			want[id] = true
		}
		var srcs []intel.Source
		for _, s := range cat.Filter(intel.KindFeed, "", "") {
			if len(want) == 0 || want[s.ID] {
				srcs = append(srcs, s)
			}
		}
		sy := &intel.Syncer{Dir: *dir, Index: intel.NewIndex(), Par: *par}
		ok := 0
		for _, r := range sy.Sync(context.Background(), srcs) {
			if r.OK {
				ok++
				fmt.Printf("ok    %-34s %8d indicators  %s\n", r.ID, r.IOCs, r.Elapsed)
			} else {
				fmt.Printf("FAIL  %-34s %s\n", r.ID, r.Error)
			}
		}
		fmt.Printf("\n%d/%d feeds synced into %s\n", ok, len(srcs), *dir)
	case "lookup":
		fs := flag.NewFlagSet("lookup", flag.ExitOnError)
		dir := fs.String("intel", "./intel", "feed directory")
		run := fs.Bool("run", false, "also execute ready API sources")
		fs.Parse(args[1:])
		if fs.NArg() != 1 {
			log.Fatal("usage: tracewire intel lookup [-run] IOC")
		}
		idx := intel.NewIndex()
		idx.LoadDir(*dir)
		l := intel.Resolve(cat, idx, fs.Arg(0))
		if l.Type == "" {
			log.Fatalf("%q is not a recognised indicator", fs.Arg(0))
		}
		fmt.Printf("%s (%s)\nlocal feed hits: %v\n\npivots:\n", l.Normaliz, l.Type, l.Hits)
		for _, p := range l.Pivots {
			fmt.Printf("  %-44s %s\n", p.Name, p.URL)
		}
		if *run {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			for _, r := range intel.RunAPIs(ctx, cat, nil, fs.Arg(0), nil) {
				b, _ := json.Marshal(r.Body)
				if len(b) > 300 {
					b = append(b[:300], []byte("...\"")...)
				}
				fmt.Printf("\n== %s [%d] %s\n%s\n", r.Name, r.Status, r.Error, b)
			}
		}
	default:
		log.Fatalf("unknown intel command %q", args[0])
	}
}

// ---- backends: ClickHouse (logs DB + platform DB) and Keycloak ----

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

type backendFlags struct {
	chURL, chUser, logsDB, platDB *string
	keep                          *int
	rulesDir                      *string
}

func addBackendFlags(fs *flag.FlagSet) *backendFlags {
	return &backendFlags{
		chURL:    fs.String("clickhouse", env("CLICKHOUSE_URL", "http://localhost:8123"), "ClickHouse HTTP URL (env CLICKHOUSE_URL; password via CLICKHOUSE_PASSWORD)"),
		chUser:   fs.String("clickhouse-user", env("CLICKHOUSE_USER", "default"), "ClickHouse user (env CLICKHOUSE_USER)"),
		logsDB:   fs.String("logs-db", env("TRACEWIRE_LOGS_DB", "tracewire_logs"), "ClickHouse database for the log store"),
		platDB:   fs.String("platform-db", env("TRACEWIRE_PLATFORM_DB", "tracewire_platform"), "ClickHouse database for users, alerts, rules, keys, audit"),
		keep:     fs.Int("retention-days", 30, "days of events to keep (by ingestion time)"),
		rulesDir: fs.String("rules", "./rules.d", "seed rules loaded into the platform DB when it has none"),
	}
}

type backend struct {
	Logs *store.ClickHouse
	Plat *platform.Platform
	Eng  *rules.Engine
}

func (b *backend) Close() {
	if err := b.Logs.Close(); err != nil {
		log.Printf("close log store: %v", err)
	}
	if err := b.Plat.Close(); err != nil {
		log.Printf("close platform store: %v", err)
	}
}

func (bf *backendFlags) open() *backend {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cfg := chdb.Config{URL: *bf.chURL, User: *bf.chUser, Password: os.Getenv("CLICKHOUSE_PASSWORD")}
	onErr := func(err error) { log.Printf("clickhouse: %v", err) }
	logs, err := store.OpenClickHouse(ctx, chdb.New(cfg, *bf.logsDB), *bf.keep, onErr)
	if err != nil {
		log.Fatalf("log store (%s db %s): %v", *bf.chURL, *bf.logsDB, err)
	}
	plat, err := platform.Open(ctx, chdb.New(cfg, *bf.platDB), onErr)
	if err != nil {
		log.Fatalf("platform store (db %s): %v", *bf.platDB, err)
	}
	eng := rules.New()
	has, err := plat.HasRules()
	if err != nil {
		log.Fatalf("platform rules: %v", err)
	}
	if !has {
		if err := eng.LoadDir(*bf.rulesDir); err != nil {
			log.Fatalf("seed rules: %v", err)
		}
		for _, r := range eng.Rules() {
			if err := plat.SaveRule(r, "seed"); err != nil {
				log.Fatalf("seed rules: %v", err)
			}
		}
		log.Printf("seeded %d rules from %s", len(eng.Rules()), *bf.rulesDir)
	} else {
		rs, err := plat.ListRules()
		if err != nil {
			log.Fatalf("load rules: %v", err)
		}
		if err := eng.SetRules(rs); err != nil {
			log.Fatalf("load rules: %v", err)
		}
	}
	eng.OnSaveError = func(err error) { log.Printf("alert persistence: %v", err) }
	if err := eng.UseStore(plat); err != nil {
		log.Fatalf("load alerts: %v", err)
	}
	return &backend{Logs: logs, Plat: plat, Eng: eng}
}

func oidcFromEnv() (*auth.OIDC, string) {
	iss := os.Getenv("KEYCLOAK_ISSUER")
	if iss == "" {
		return nil, ""
	}
	cid := env("KEYCLOAK_CLIENT_ID", "tracewire")
	o, err := auth.New(auth.Config{Issuer: iss, DiscoveryBase: os.Getenv("KEYCLOAK_DISCOVERY_URL"), ClientID: cid})
	if err != nil {
		log.Fatalf("keycloak: %v", err)
	}
	return o, cid
}

// ---- SMB share / folder watching ----

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

type watchFlags struct {
	smb, dirs        multi
	user, domain     *string
	interval, minAge *time.Duration
	keep, norecurse  *bool
	patterns         *string
	maxMB            *int
	noDetect         *bool
}

func addWatchFlags(fs *flag.FlagSet) *watchFlags {
	w := &watchFlags{}
	fs.Var(&w.smb, "smb", "SMB share to ingest from: smb://[domain;]user@host[:port]/share[/dir] (repeatable; password via TRACEWIRE_SMB_PASSWORD)")
	fs.Var(&w.dirs, "watch", "directory to ingest from: local, mounted share, or UNC path like \\\\srv\\logs (repeatable)")
	w.user = fs.String("smb-user", "", "SMB user (overrides the one in the URL)")
	w.domain = fs.String("smb-domain", "", "SMB domain/workgroup")
	w.interval = fs.Duration("watch-interval", 30*time.Second, "how often to scan")
	w.minAge = fs.Duration("watch-min-age", 15*time.Second, "ignore files modified more recently than this (still being written)")
	w.keep = fs.Bool("watch-keep", false, "do NOT delete files after ingestion (default: delete once safely stored)")
	w.norecurse = fs.Bool("watch-flat", false, "do not descend into sub-directories")
	w.patterns = fs.String("watch-pattern", "", "comma-separated globs on file names, e.g. '*.log,*.gz,*.json' (default: all)")
	w.maxMB = fs.Int("watch-max-mb", 1024, "skip files larger than this many MB")
	w.noDetect = fs.Bool("watch-no-detect", false, "ingest without running detection rules")
	return w
}

// build turns the flags into watcher configs (one per share/dir).
func (wf *watchFlags) build(srv *api.Server, plat *platform.Platform) []watcher.Config {
	var pats []string
	for _, p := range strings.Split(*wf.patterns, ",") {
		if p = strings.TrimSpace(p); p != "" {
			pats = append(pats, p)
		}
	}
	mk := func(label string, open func() (watcher.FS, error)) watcher.Config {
		return watcher.Config{
			Label: label, Open: open, Interval: *wf.interval, MinAge: *wf.minAge, Delete: !*wf.keep,
			Recursive: !*wf.norecurse, Patterns: pats, MaxBytes: int64(*wf.maxMB) << 20,
			Journal: plat.Journal(),
			Sync:    srv.Store.Sync,
			Logf:    func(f string, a ...any) { log.Printf("[watch "+label+"] "+f, a...) },
			Ingest: func(name string, r io.Reader) ([]importer.Result, error) {
				return srv.IngestFile(name, r, importer.Options{Origin: label}, !*wf.noDetect)
			},
		}
	}
	var out []watcher.Config
	for _, raw := range wf.smb {
		t, err := watcher.ParseSMBURL(raw)
		if err != nil {
			log.Fatal(err)
		}
		if *wf.user != "" {
			t.User = *wf.user
		}
		if *wf.domain != "" {
			t.Domain = *wf.domain
		}
		if t.User == "" {
			log.Fatalf("smb: no user for %s (use user@host in the URL or -smb-user)", raw)
		}
		pw := os.Getenv("TRACEWIRE_SMB_PASSWORD")
		t2 := t
		out = append(out, mk(fmt.Sprintf("smb://%s/%s/%s", t.Host, t.Share, t.Dir), func() (watcher.FS, error) { return watcher.NewSMB(t2, pw) }))
	}
	for _, d := range wf.dirs {
		d := d
		out = append(out, mk(d, func() (watcher.FS, error) { return watcher.NewLocal(d) }))
	}
	return out
}

// cmdDrain runs one scan of the configured shares/dirs and exits (cron-friendly).
func cmdDrain(args []string) {
	fs := flag.NewFlagSet("drain", flag.ExitOnError)
	bf := addBackendFlags(fs)
	intelDir := fs.String("intel", "./intel", "synced threat-intel feeds (enrichment)")
	wf := addWatchFlags(fs)
	fs.Parse(args)
	if len(wf.smb)+len(wf.dirs) == 0 {
		fmt.Fprintln(os.Stderr, "usage: tracewire drain (-smb URL | -watch DIR)... [flags]")
		os.Exit(2)
	}
	be := bf.open()
	defer be.Close()
	st, eng := be.Logs, be.Eng
	idx := intel.NewIndex()
	idx.LoadDir(*intelDir)
	srv := &api.Server{Store: st, Engine: eng, Index: idx, Platform: be.Plat}
	failed := 0
	for _, cfg := range wf.build(srv, be.Plat) {
		cfg.MinAge = *wf.minAge
		w, err := watcher.New(cfg)
		if err != nil {
			log.Fatal(err)
		}
		if err := w.ScanOnce(context.Background()); err != nil {
			log.Printf("%s: %v", cfg.Label, err)
			failed++
			continue
		}
		s := w.Status()
		fmt.Printf("%s: %d files seen, %d ingested (%d events), %d removed, %d failed, %d still being written\n", s.Target, s.Seen, s.Ingested, s.Events, s.Deleted, s.Failed, s.Waiting)
		failed += s.Failed
	}
	fmt.Printf("alerts raised: %d\n", eng.AlertCount())
	if failed > 0 {
		os.Exit(1)
	}
}
