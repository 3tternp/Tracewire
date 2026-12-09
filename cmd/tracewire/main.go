// Command tracewire runs the SIEM: HTTP API + UI, optional syslog UDP listener.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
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
