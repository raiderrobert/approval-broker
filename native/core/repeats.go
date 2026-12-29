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
	mu     sync.Mutex
	store  *Store
	window time.Duration
	since  time.Time
	seen   map[string]*repeated
	order  []*repeated
}

// record writes the first refusal of each kind at once and only counts the
// rest, so refusals add a limited number of lines per window.
func (r *repeats) record(event, level string, row Row) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.flushLocked(false); err != nil {
		return err
	}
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
	err = r.store.Record(event, level, row)
	if err != nil {
		known.extra++
	}
	return err
}

func (r *repeats) flush(all bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.flushLocked(all)
}

func (r *repeats) flushLocked(all bool) error {
	if len(r.seen) == 0 || !all && time.Since(r.since) < r.window {
		return nil
	}
	for len(r.order) > 0 {
		known := r.order[0]
		if known.extra > 0 {
			row := Row{"repeats": known.extra, "since": r.since.UTC().Format(time.RFC3339)}
			maps.Copy(row, known.row)
			if err := r.store.Record(known.event, known.level, row); err != nil {
				return err
			}
		}
		r.order = r.order[1:]
	}
	r.seen, r.order = nil, nil
	return nil
}
