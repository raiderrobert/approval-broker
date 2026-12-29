package core

import (
	"context"
	"maps"
	"sync"
	"time"
)

type entry struct {
	event string
	level string
	row   Row
	after <-chan struct{}
}

// journal writes log lines in order on its own goroutine, so adding a line
// never waits for the disk. A line that cannot be written stays first in the
// queue until the next line is added.
type journal struct {
	store  *Store
	failed func()

	mu      sync.Mutex
	entries []entry
	busy    chan struct{}
}

// add queues a line. If after is set, the line is written once after closes.
func (j *journal) add(event, level string, details Row, after <-chan struct{}) {
	row := Row{"time": time.Now().UTC().Format(time.RFC3339Nano)}
	maps.Copy(row, details)
	j.mu.Lock()
	defer j.mu.Unlock()
	j.entries = append(j.entries, entry{event, level, row, after})
	j.startLocked()
}

func (j *journal) startLocked() {
	if j.busy == nil && len(j.entries) > 0 {
		j.busy = make(chan struct{})
		go j.write(j.busy)
	}
}

func (j *journal) write(done chan struct{}) {
	defer close(done)
	for {
		j.mu.Lock()
		if len(j.entries) == 0 {
			j.busy = nil
			j.mu.Unlock()
			return
		}
		next := j.entries[0]
		j.mu.Unlock()
		if next.after != nil {
			<-next.after
		}
		if err := j.store.Record(next.event, next.level, next.row); err != nil {
			j.failed()
			j.mu.Lock()
			j.busy = nil
			j.mu.Unlock()
			return
		}
		j.mu.Lock()
		j.entries = j.entries[1:]
		j.mu.Unlock()
	}
}

// settle waits until the queue is written, a write fails or ctx ends.
func (j *journal) settle(ctx context.Context) {
	j.mu.Lock()
	j.startLocked()
	busy := j.busy
	j.mu.Unlock()
	if busy == nil {
		return
	}
	select {
	case <-busy:
	case <-ctx.Done():
	}
}
