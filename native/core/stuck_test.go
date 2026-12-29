package core

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func (r *rig) stickLog() {
	r.store.mu.Lock()
	r.t.Cleanup(r.store.mu.Unlock)
}

func (r *rig) breakLog() {
	r.t.Helper()
	path := r.store.Path("audit.jsonl")
	if err := errors.Join(os.Remove(path), os.Mkdir(path, 0o700)); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) watch() {
	ctx, stop := context.WithCancel(context.Background())
	r.t.Cleanup(stop)
	go r.Watch(ctx)
}

func (r *rig) within(limit time.Duration, what string, do func()) {
	r.t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		do()
	}()
	select {
	case <-done:
	case <-time.After(limit):
		r.t.Fatal(what)
	}
}

func TestLockEndsAccessWhileARefusalIsStuck(t *testing.T) {
	for name, refuse := range map[string]func(*rig){
		"request": func(r *rig) { _ = r.Request("unknown", "reason", nil) },
		"call":    func(r *rig) { _ = r.provider.record(Row{"decision": "deny", "tool": "x"}) },
		"summary": func(r *rig) {
			r.repeats.mu.Lock()
			r.repeats.window = 0
			r.repeats.mu.Unlock()
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.open()
			for range 3 {
				_ = r.Revoke("other")
			}
			r.log()
			r.stickLog()
			r.watch()
			go refuse(r)
			time.Sleep(1200 * time.Millisecond)
			if closed(r.provider.run) {
				t.Fatal("closed early")
			}
			r.set(State{Locked: true})
			r.within(1500*time.Millisecond, "a stuck refusal kept access open after a lock", func() { <-r.provider.run.done })
			r.within(200*time.Millisecond, "a stuck refusal blocked status and end", func() {
				if r.Status() != "closed" {
					t.Error("still open")
				}
				r.End("ended by request")
			})
		})
	}
}

func TestNothingOpensWhileTheLogIsStuck(t *testing.T) {
	r := newRig(t)
	r.prompter.wait = make(chan struct{})
	go func() { _ = r.Request("sample-read", "reason", nil) }()
	r.waitForPrompt()
	r.stickLog()
	close(r.prompter.wait)
	time.Sleep(200 * time.Millisecond)
	r.within(200*time.Millisecond, "the approval held the lock check", r.look)
	r.within(200*time.Millisecond, "status waited for the log", func() {
		if r.Status() != "closed" {
			t.Error("opened before the approval was recorded")
		}
	})
}

func TestFailedSummaryEndsAccess(t *testing.T) {
	r := newRig(t)
	r.open()
	for range 3 {
		_ = r.Request("unknown", "reason", nil)
	}
	r.log()
	r.breakLog()
	r.repeats.window = 0
	r.watch()
	r.within(1500*time.Millisecond, "still open after a summary could not be written", func() { <-r.provider.run.done })
}

func TestFailedRefusalEndsAccess(t *testing.T) {
	r := newRig(t)
	r.open()
	r.breakLog()
	_ = r.Request("unknown", "reason", nil)
	r.within(time.Second, "still open after a refusal could not be written", func() { <-r.provider.run.done })
}

func TestLogKeepsItsOrder(t *testing.T) {
	r := newRig(t)
	before := len(r.log())
	for range 20 {
		r.open()
		r.End("ended by request")
	}
	var events []string
	for line := range strings.Lines(r.log()[before:]) {
		var row struct {
			Event string `json:"event"`
		}
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			t.Fatal(err)
		}
		events = append(events, row.Event)
	}
	if want := slices.Repeat([]string{"asked", "approved", "ended"}, 20); !slices.Equal(events, want) {
		t.Fatal(events)
	}
}

func TestQueuedLinesSurviveAFailedWrite(t *testing.T) {
	r := newRig(t)
	r.open()
	r.log()
	r.breakLog()
	_ = r.Request("unknown", "reason", nil)
	r.within(time.Second, "still open", func() { <-r.provider.run.done })
	r.journal.settle(context.Background())
	if err := os.Remove(r.store.Path("audit.jsonl")); err != nil {
		t.Fatal(err)
	}
	log := r.log()
	if strings.Count(log, "\n") != 2 || strings.Index(log, "unknown access level") > strings.Index(log, `"cause":"log failure"`) {
		t.Fatal(log)
	}
}
