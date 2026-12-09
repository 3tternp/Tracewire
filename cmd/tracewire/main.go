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
	"github.com/3tternp/tracewire/internal/importer"
	"github.com/3tternp/tracewire/internal/ingest"
	"github.com/3tternp/tracewire/internal/intel"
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
	data := flag.String("data", "./data", "event storage directory")
	rulesDir := flag.String("rules", "./rules.d", "directory of JSON rule files")
	syslogAddr := flag.String("syslog", "", "UDP syslog listen address, e.g. :5514 (disabled if empty)")
	keep := flag.Int("retention-days", 30, "days of events to keep")
	intelDir := flag.String("intel", "./intel", "directory for synced threat-intel feeds")
	syncEvery := flag.Duration("intel-sync", 0, "re-sync feeds on this interval, e.g. 6h (0 = manual only)")
	wf := addWatchFlags(flag.CommandLine)
	flag.Parse()

	st, err := store.Open(*data)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	defer st.Close()

	eng := rules.New()
	if err := eng.LoadDir(*rulesDir); err != nil {
		log.Fatalf("load rules: %v", err)
	}
	if err := eng.Persist(filepath.Join(*data, "alerts.jsonl")); err != nil {
		log.Fatalf("alerts persistence: %v", err)
	}
	defer eng.ClosePersist()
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

	srv := &api.Server{Store: st, Engine: eng, Key: os.Getenv("TRACEWIRE_KEY"), UI: web.FS(), Catalog: cat, Index: idx, Syncer: sy}
	if srv.Key == "" {
		log.Println("WARNING: TRACEWIRE_KEY not set; API is unauthenticated")
	}

	for _, wcfg := range wf.build(srv, *data) {
		w, err := watcher.New(wcfg)
		if err != nil {
			log.Fatalf("watcher: %v", err)
		}
		srv.Watchers = append(srv.Watchers, w)
		go w.Run(context.Background())
		log.Printf("watching %s every %s (delete after ingest: %v)", wcfg.Label, wcfg.Interval, wcfg.Delete)
	}

	if *syslogAddr != "" {
		pc, err := net.ListenPacket("udp", *syslogAddr)
		if err != nil {
			log.Fatalf("syslog listen: %v", err)
		}
		go func() {
			buf := make([]byte, 65535)
			for {
				n, _, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				if _, _, err := srv.Process(ingest.ParseSyslog(string(buf[:n]))); err != nil {
					log.Printf("syslog store: %v", err)
				}
			}
		}()
		log.Printf("syslog UDP on %s", *syslogAddr)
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

	go func() {
		for range time.Tick(6 * time.Hour) {
			if n := st.Purge(*keep); n > 0 {
				log.Printf("retention: removed %d segment(s)", n)
			}
		}
	}()

	log.Printf("tracewire listening on %s (%d events, %d rules)", *addr, st.Len(), len(eng.Rules()))
	log.Fatal((&http.Server{Addr: *addr, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}).ListenAndServe())
}

// cmdImport loads log files straight into the data directory (stop the server first,
// or use POST /api/import against a running one).
func cmdImport(args []string) {
	fs := flag.NewFlagSet("import", flag.ExitOnError)
	data := fs.String("data", "./data", "event storage directory")
	rulesDir := fs.String("rules", "./rules.d", "directory of JSON rule files")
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
	st, err := store.Open(*data)
	if err != nil {
		log.Fatal(err)
	}
	defer st.Close()
	eng := rules.New()
	if err := eng.LoadDir(*rulesDir); err != nil {
		log.Fatalf("load rules: %v", err)
	}
	if err := eng.Persist(filepath.Join(*data, "alerts.jsonl")); err != nil {
		log.Fatalf("alerts persistence: %v", err)
	}
	defer eng.ClosePersist()
	idx := intel.NewIndex()
	idx.LoadDir(*intelDir)
	srv := &api.Server{Store: st, Engine: eng, Index: idx}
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
func (wf *watchFlags) build(srv *api.Server, dataDir string) []watcher.Config {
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
			JournalPath: filepath.Join(dataDir, "ingest-journal.jsonl"),
			Sync:        srv.Store.Sync,
			Logf:        func(f string, a ...any) { log.Printf("[watch "+label+"] "+f, a...) },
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
	data := fs.String("data", "./data", "event storage directory")
	rulesDir := fs.String("rules", "./rules.d", "directory of JSON rule files")
	intelDir := fs.String("intel", "./intel", "synced threat-intel feeds (enrichment)")
	wf := addWatchFlags(fs)
	fs.Parse(args)
	if len(wf.smb)+len(wf.dirs) == 0 {
		fmt.Fprintln(os.Stderr, "usage: tracewire drain (-smb URL | -watch DIR)... [flags]")
		os.Exit(2)
	}
	st, err := store.Open(*data)
	if err != nil {
		log.Fatal(err)
	}
	defer st.Close()
	eng := rules.New()
	if err := eng.LoadDir(*rulesDir); err != nil {
		log.Fatalf("load rules: %v", err)
	}
	if err := eng.Persist(filepath.Join(*data, "alerts.jsonl")); err != nil {
		log.Fatal(err)
	}
	defer eng.ClosePersist()
	idx := intel.NewIndex()
	idx.LoadDir(*intelDir)
	srv := &api.Server{Store: st, Engine: eng, Index: idx}
	failed := 0
	for _, cfg := range wf.build(srv, *data) {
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
