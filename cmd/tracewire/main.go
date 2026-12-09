// Command tracewire runs the SIEM: HTTP API + UI, optional syslog UDP listener.
package main

import (
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/3tternp/tracewire/internal/api"
	"github.com/3tternp/tracewire/internal/ingest"
	"github.com/3tternp/tracewire/internal/rules"
	"github.com/3tternp/tracewire/internal/store"
	"github.com/3tternp/tracewire/web"
)

func main() {
	addr := flag.String("addr", ":8080", "HTTP listen address")
	data := flag.String("data", "./data", "event storage directory")
	rulesDir := flag.String("rules", "./rules.d", "directory of JSON rule files")
	syslogAddr := flag.String("syslog", "", "UDP syslog listen address, e.g. :5514 (disabled if empty)")
	keep := flag.Int("retention-days", 30, "days of events to keep")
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
	eng.OnAlert = func(a *rules.Alert) {
		log.Printf("ALERT %s [%s] %s group=%q hits=%d", a.ID, a.Severity, a.Name, a.Group, a.Count)
	}

	srv := &api.Server{Store: st, Engine: eng, Key: os.Getenv("TRACEWIRE_KEY"), UI: web.FS()}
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
