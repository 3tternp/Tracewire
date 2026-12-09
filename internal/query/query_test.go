package query

import (
	"testing"

	"github.com/3tternp/tracewire/internal/store"
)

func TestMatch(t *testing.T) {
	e := &store.Event{Host: "web-1", Level: "error", Msg: "Failed login for root", Fields: map[string]string{"src_ip": "10.0.0.9"}}
	cases := []struct {
		q    string
		want bool
	}{
		{"", true},
		{"host=web-1", true},
		{"host=web-2", false},
		{`msg~"failed LOGIN"`, true},
		{"failed", true},
		{"level!=info AND src_ip=10.0.0.9", true},
		{"host=nope OR level=error", true},
		{"host=nope AND level=error", false},
		{"msg!~root", false},
	}
	for _, c := range cases {
		q, err := Parse(c.q)
		if err != nil {
			t.Fatalf("%q: %v", c.q, err)
		}
		if got := q.Match(e); got != c.want {
			t.Errorf("%q = %v, want %v", c.q, got, c.want)
		}
	}
}

func TestParseErrors(t *testing.T) {
	for _, bad := range []string{`msg~"open`, "a=1 AND", "a=1 b=2"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}
