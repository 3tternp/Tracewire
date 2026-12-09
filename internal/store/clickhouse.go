package store

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/3tternp/tracewire/internal/chdb"
)

const chTime = "2006-01-02 15:04:05.000"

// ClickHouse stores events in the logs database (one table, partitioned by day).
type ClickHouse struct {
	c   *chdb.Client
	ins *chdb.Inserter
}

type chRow struct {
	ID     uint64            `json:"id"`
	Time   string            `json:"time"`
	Source string            `json:"source"`
	Host   string            `json:"host"`
	Level  string            `json:"level"`
	Msg    string            `json:"msg"`
	Fields map[string]string `json:"fields"`
}

// OpenClickHouse creates the logs database/table if needed and applies retention
// (a ClickHouse TTL, so old partitions are dropped by the server itself).
func OpenClickHouse(ctx context.Context, c *chdb.Client, retentionDays int, onErr func(error)) (*ClickHouse, error) {
	if retentionDays <= 0 {
		retentionDays = 30
	}
	if err := c.CreateDatabase(ctx); err != nil {
		return nil, err
	}
	ddl := `CREATE TABLE IF NOT EXISTS events (
  id UInt64,
  time DateTime64(3, 'UTC'),
  ingested DateTime64(3, 'UTC') DEFAULT now64(3),
  source LowCardinality(String),
  host LowCardinality(String),
  level LowCardinality(String),
  msg String,
  fields Map(String, String),
  INDEX idx_msg msg TYPE tokenbf_v1(32768, 3, 0) GRANULARITY 1,
  INDEX idx_fvals mapValues(fields) TYPE tokenbf_v1(32768, 3, 0) GRANULARITY 1
) ENGINE = MergeTree
PARTITION BY toDate(time)
ORDER BY (toStartOfHour(time), host, source, time, id)
TTL toDateTime(ingested) + INTERVAL ` + fmt.Sprint(retentionDays) + ` DAY`
	if err := c.Exec(ctx, ddl, nil); err != nil {
		return nil, err
	}
	if err := c.Exec(ctx, "ALTER TABLE events MODIFY TTL toDateTime(ingested) + INTERVAL "+fmt.Sprint(retentionDays)+" DAY", nil); err != nil {
		return nil, err
	}
	s := &ClickHouse{c: c, ins: chdb.NewInserter(c, "events", 20000, time.Second)}
	s.ins.OnError = onErr
	return s, nil
}

func toRow(e *Event) chRow {
	f := e.Fields
	if f == nil {
		f = map[string]string{}
	}
	return chRow{e.ID, e.Time.UTC().Format(chTime), e.Source, e.Host, e.Level, e.Msg, f}
}

func (s *ClickHouse) prepare(e *Event) {
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	e.Time = e.Time.UTC().Truncate(time.Millisecond)
	e.ID = NewID()
}

func (s *ClickHouse) Append(e Event) (*Event, error) {
	s.prepare(&e)
	if err := s.ins.Add(toRow(&e)); err != nil {
		return &e, nil // queued; the background flusher retries and Sync reports persistent failure
	}
	return &e, nil
}

func (s *ClickHouse) AppendBatch(batch []Event) ([]*Event, error) {
	sort.SliceStable(batch, func(i, j int) bool { return batch[i].Time.Before(batch[j].Time) })
	out := make([]*Event, len(batch))
	rows := make([]any, len(batch))
	for i := range batch {
		s.prepare(&batch[i])
		ev := batch[i]
		out[i] = &ev
		rows[i] = toRow(&ev)
	}
	if err := s.ins.AddAll(rows); err != nil {
		return out, err
	}
	return out, nil
}

// orderBy renders the ORDER BY list. Free-form fields sort numerically when numeric (numbers
// before text), matching Memory; ties fall back to newest first.
func orderBy(o []Sort, b *SQLBuilder) string {
	var parts []string
	for _, k := range o {
		dir := "ASC"
		if k.Desc {
			dir = "DESC"
		}
		switch k.Field {
		case "time", "source", "host", "level", "msg":
			parts = append(parts, k.Field+" "+dir)
		default:
			c := b.Col(k.Field)
			parts = append(parts, "toFloat64OrNull("+c+") "+dir+" NULLS LAST", c+" "+dir)
		}
	}
	return strings.Join(append(parts, "time DESC", "id DESC"), ", ")
}

// whereOf renders a Filter as a list of ANDed conditions.
func whereOf(f Filter, b *SQLBuilder) []string {
	where := []string{"1"}
	if f.Query != nil {
		where = append(where, "("+f.Query.SQL(b)+")")
	}
	if !f.Since.IsZero() {
		where = append(where, "time >= parseDateTime64BestEffort("+b.Param(f.Since.UTC().Format(chTime))+", 3, 'UTC')")
	}
	return where
}

func (s *ClickHouse) Search(ctx context.Context, f Filter) ([]*Event, error) {
	b := NewSQLBuilder()
	where := whereOf(f, b)
	limit := f.Limit
	if limit <= 0 || limit > 10000 {
		limit = 100
	}
	sql := "SELECT id, time, source, host, level, msg, fields FROM events WHERE " + strings.Join(where, " AND ") +
		" ORDER BY " + orderBy(f.Order, b) + fmt.Sprintf(" LIMIT %d", limit)
	out := []*Event{}
	err := s.c.Query(ctx, sql, b.Params, func(raw json.RawMessage) error {
		var r chRow
		if err := json.Unmarshal(raw, &r); err != nil {
			return err
		}
		t, err := time.ParseInLocation(chTime, r.Time, time.UTC)
		if err != nil {
			return err
		}
		out = append(out, &Event{ID: r.ID, Time: t, Source: r.Source, Host: r.Host, Level: r.Level, Msg: r.Msg, Fields: r.Fields})
		return nil
	})
	return out, err
}

func (s *ClickHouse) Count(ctx context.Context) (int64, error) {
	var n int64
	err := s.c.Query(ctx, "SELECT count() AS n FROM events", nil, func(raw json.RawMessage) error {
		var r struct {
			N int64 `json:"n"`
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			return err
		}
		n = r.N
		return nil
	})
	return n, err
}

func (s *ClickHouse) Sync() error  { return s.ins.Flush() }
func (s *ClickHouse) Close() error { return s.ins.Close() }
