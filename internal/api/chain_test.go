package api

import (
	"testing"
	"time"

	"github.com/3tternp/tracewire/internal/store"
)

func TestBuildChains(t *testing.T) {
	now := time.Now()
	ev := func(id uint64, host, pid, ppid, proc string, off int) *store.Event {
		return &store.Event{ID: id, Host: host, Time: now.Add(time.Duration(off) * time.Second),
			Fields: map[string]string{"pid": pid, "ppid": ppid, "process": proc}}
	}
	evs := []*store.Event{
		ev(1, "h1", "100", "1", "winword.exe", 0),
		ev(2, "h1", "200", "100", "powershell.exe", 1),
		ev(3, "h1", "300", "200", "whoami.exe", 2),
		ev(4, "h1", "300", "200", "whoami.exe", 3), // second event, same process
		ev(5, "h2", "100", "1", "explorer.exe", 0), // same pid on another host: separate tree
		ev(6, "h2", "7", "7", "loop.exe", 0),       // self-parent must not recurse
		{ID: 9, Host: "h1", Time: now, Fields: map[string]string{"msg": "no pid"}},
	}
	refs := map[uint64][]alertRef{2: {{"Encoded PowerShell", "high"}}, 3: {{"Recon", "medium"}}}
	got := buildChains(evs, refs, false)
	if len(got) != 3 {
		t.Fatalf("want 3 trees, got %d", len(got))
	}
	top := got[0]
	if top.Host != "h1" || top.Nodes != 3 || top.Severity != "high" || top.Alerts != 2 {
		t.Fatalf("top tree wrong: %+v", top)
	}
	if top.Root.Process != "winword.exe" || top.Root.Children[0].Process != "powershell.exe" ||
		top.Root.Children[0].Children[0].Events != 2 {
		t.Fatalf("chain wrong")
	}
	if n := len(buildChains(evs, refs, true)); n != 1 {
		t.Fatalf("alerted-only want 1, got %d", n)
	}
}
