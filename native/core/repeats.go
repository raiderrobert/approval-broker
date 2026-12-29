package core

import (
	"encoding/json"
	"maps"
	"sync"
	"time"
)

const (
	repeatWindow = time.Hour
	repeatKinds  = 20
)

type repeated struct {
	event string
	level string
	row   Row
	extra int
}

type repeats struct {
	mu      sync.Mutex
	journal *journal
	window  time.Duration
	since   time.Time
	seen    map[string]*repeated
	order   []*repeated
}

// record queues the first refusal of each kind at once and only counts the
// rest, so refusals add a limited number of lines per window. It never waits
// for the disk.
func (r *repeats) record(event, level string, row Row) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.flushLocked(false)
	key, err := json.Marshal([]any{event, level, row})
	if err != nil {
		return err
	}
	name := string(key)
	if r.seen[name] == nil && len(r.seen) >= repeatKinds {
		name, event, level, row = "", "refused", "", Row{"why": "other refusals"}
	}
	if known := r.seen[name]; known != nil {
		known.extra++
		return nil
	}
	if len(r.seen) == 0 {
		r.since, r.seen = time.Now(), map[string]*repeated{}
	}
	known := &repeated{event: event, level: level, row: maps.Clone(row)}
	r.seen[name] = known
	r.order = append(r.order, known)
	r.journal.add(event, level, row, nil)
	return nil
}

func (r *repeats) flush(all bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.flushLocked(all)
}

func (r *repeats) flushLocked(all bool) {
	if len(r.seen) == 0 || !all && time.Since(r.since) < r.window {
		return
	}
	for _, known := range r.order {
		if known.extra > 0 {
			row := Row{"repeats": known.extra, "since": r.since.UTC().Format(time.RFC3339)}
			maps.Copy(row, known.row)
			r.journal.add(known.event, known.level, row, nil)
		}
	}
	r.seen, r.order = nil, nil
}
