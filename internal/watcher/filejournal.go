package watcher

import (
	"bufio"
	"encoding/json"
	"os"
)

// FileJournal is a JSONL-file Journal for standalone use and tests. Tracewire itself
// uses the platform database.
type FileJournal string

func (f FileJournal) Append(e JournalEntry) error {
	h, err := os.OpenFile(string(f), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer h.Close()
	b, _ := json.Marshal(e)
	if _, err := h.Write(append(b, '\n')); err != nil {
		return err
	}
	return h.Sync()
}

func (f FileJournal) Load() ([]JournalEntry, error) {
	h, err := os.Open(string(f))
	if err != nil {
		return nil, nil
	}
	defer h.Close()
	var out []JournalEntry
	sc := bufio.NewScanner(h)
	sc.Buffer(make([]byte, 1<<20), 4<<20)
	for sc.Scan() {
		var e JournalEntry
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			out = append(out, e)
		}
	}
	return out, nil
}
