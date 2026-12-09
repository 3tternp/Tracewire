// Package chdb is a minimal ClickHouse client over the HTTP interface (stdlib only).
// It supports parameterised queries, JSONEachRow reads/writes and a batching inserter.
package chdb

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Config selects a ClickHouse server. Database is set per call site (logs vs platform).
type Config struct {
	URL      string // http://host:8123
	User     string
	Password string
	HTTP     *http.Client
}

// Client talks to one ClickHouse server, scoped to a database.
type Client struct {
	cfg Config
	DB  string
}

func New(cfg Config, db string) *Client {
	if cfg.URL == "" {
		cfg.URL = "http://localhost:8123"
	}
	if cfg.User == "" {
		cfg.User = "default"
	}
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: 60 * time.Second}
	}
	return &Client{cfg: cfg, DB: db}
}

// WithDB returns a client for another database on the same server.
func (c *Client) WithDB(db string) *Client { return &Client{cfg: c.cfg, DB: db} }

// Error is a ClickHouse server error.
type Error struct {
	Status int
	Body   string
}

func (e *Error) Error() string {
	return fmt.Sprintf("clickhouse: HTTP %d: %s", e.Status, strings.TrimSpace(e.Body))
}

func (c *Client) do(ctx context.Context, query string, params map[string]string, body io.Reader, extra url.Values) ([]byte, error) {
	q := url.Values{}
	if c.DB != "" {
		q.Set("database", c.DB)
	}
	for k, v := range extra {
		q[k] = v
	}
	for k, v := range params {
		q.Set("param_"+k, escapeParam(v))
	}
	var reqBody io.Reader
	if body == nil {
		reqBody = strings.NewReader(query) // query in the body keeps URLs short
	} else {
		q.Set("query", query)
		reqBody = body
	}
	req, err := http.NewRequestWithContext(ctx, "POST", c.cfg.URL+"/?"+q.Encode(), reqBody)
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(c.cfg.User, c.cfg.Password)
	resp, err := c.cfg.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return nil, &Error{resp.StatusCode, string(b)}
	}
	return b, nil
}

// escapeParam applies ClickHouse's TabSeparated escaping, which it expects for
// query parameters passed in the URL (backslash, tab, newline, CR, NUL).
func escapeParam(v string) string {
	return strings.NewReplacer(`\`, `\\`, "\t", `\t`, "\n", `\n`, "\r", `\r`, "\x00", `\0`).Replace(v)
}

// Exec runs a statement that returns no rows (DDL, ALTER, ...).
func (c *Client) Exec(ctx context.Context, sql string, params map[string]string) error {
	_, err := c.do(ctx, sql, params, nil, nil)
	return err
}

// Query runs a SELECT and decodes each JSON row with fn. 64-bit ints are returned as numbers.
func (c *Client) Query(ctx context.Context, sql string, params map[string]string, fn func(json.RawMessage) error) error {
	b, err := c.do(ctx, sql+" FORMAT JSONEachRow", params, nil, url.Values{"output_format_json_quote_64bit_integers": {"0"}})
	if err != nil {
		return err
	}
	for _, line := range bytes.Split(b, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		if err := fn(json.RawMessage(line)); err != nil {
			return err
		}
	}
	return nil
}

// Insert writes rows (JSON-marshalled structs/maps) into table in one request.
func (c *Client) Insert(ctx context.Context, table string, rows []any) error {
	if len(rows) == 0 {
		return nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, r := range rows {
		if err := enc.Encode(r); err != nil {
			return err
		}
	}
	_, err := c.do(ctx, "INSERT INTO "+table+" FORMAT JSONEachRow", nil, &buf, url.Values{
		"date_time_input_format":           {"best_effort"},
		"input_format_skip_unknown_fields": {"1"},
	})
	return err
}

// Ping checks connectivity and credentials.
func (c *Client) Ping(ctx context.Context) error {
	_, err := c.do(ctx, "SELECT 1", nil, nil, nil)
	return err
}

// CreateDatabase creates the client's database if it does not exist.
func (c *Client) CreateDatabase(ctx context.Context) error {
	return c.WithDB("").Exec(ctx, "CREATE DATABASE IF NOT EXISTS `"+strings.ReplaceAll(c.DB, "`", "")+"`", nil)
}

// Inserter batches rows for a table and flushes on size, interval, Flush or Close.
// Failed batches are kept and retried, so Flush returning nil means everything is stored.
type Inserter struct {
	c       *Client
	table   string
	maxRows int
	mu      sync.Mutex
	rows    []any
	flushMu sync.Mutex
	stop    chan struct{}
	done    chan struct{}
	lastErr error
	OnError func(error)
}

// NewInserter starts a background flusher (every interval) for table.
func NewInserter(c *Client, table string, maxRows int, interval time.Duration) *Inserter {
	if maxRows <= 0 {
		maxRows = 10000
	}
	if interval <= 0 {
		interval = time.Second
	}
	in := &Inserter{c: c, table: table, maxRows: maxRows, stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(in.done)
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				if err := in.Flush(); err != nil && in.OnError != nil {
					in.OnError(err)
				}
			case <-in.stop:
				return
			}
		}
	}()
	return in
}

// Add queues a row; it flushes synchronously when the batch is full.
func (in *Inserter) Add(row any) error {
	in.mu.Lock()
	in.rows = append(in.rows, row)
	full := len(in.rows) >= in.maxRows
	in.mu.Unlock()
	if full {
		return in.Flush()
	}
	return nil
}

// AddAll queues many rows, then flushes if the batch is large.
func (in *Inserter) AddAll(rows []any) error {
	in.mu.Lock()
	in.rows = append(in.rows, rows...)
	full := len(in.rows) >= in.maxRows
	in.mu.Unlock()
	if full {
		return in.Flush()
	}
	return nil
}

// Flush writes everything queued so far. On error the rows stay queued.
func (in *Inserter) Flush() error {
	in.flushMu.Lock()
	defer in.flushMu.Unlock()
	in.mu.Lock()
	batch := in.rows
	in.rows = nil
	in.mu.Unlock()
	if len(batch) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := in.c.Insert(ctx, in.table, batch); err != nil {
		in.mu.Lock()
		in.rows = append(batch, in.rows...) // keep order, retry next time
		in.mu.Unlock()
		return err
	}
	return nil
}

// Pending reports queued, not yet stored rows.
func (in *Inserter) Pending() int {
	in.mu.Lock()
	defer in.mu.Unlock()
	return len(in.rows)
}

// Close stops the flusher and performs a final flush.
func (in *Inserter) Close() error {
	close(in.stop)
	<-in.done
	return in.Flush()
}
