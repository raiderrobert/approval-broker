package core

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

type Running interface {
	Stop()
	Done() <-chan struct{}
}

type Access struct {
	Life  time.Duration
	Start func(ctx context.Context, until time.Time, record func(Row) error) (Running, error)
}

type Provider interface {
	Levels() []string
	Check(level string, secret []byte) error
	Open(ctx context.Context, level string, secret []byte) (Access, error)
	Revoke(ctx context.Context, secret []byte) error
	RevokeText() string
	NeedsLive() bool
}

const (
	refusalLimit = 3
	refusalRest  = time.Hour
)

type Broker struct {
	store     *Store
	prompter  Prompter
	providers []Provider
	session   func() State
	gap       time.Duration
	repeats   *repeats

	mu       sync.Mutex
	state    State
	stopped  bool
	refusals int
	refused  time.Time
	rest     time.Duration
	next     time.Time
	cancel   context.CancelFunc
	run      Running
	level    string
	until    time.Time
	timer    *time.Timer
}

func NewBroker(store *Store, prompter Prompter, session func() State, providers ...Provider) *Broker {
	return &Broker{store: store, prompter: prompter, providers: providers, session: session, gap: time.Minute, rest: refusalRest, repeats: &repeats{store: store, window: repeatWindow}}
}

func (b *Broker) provider(level string) Provider {
	for _, p := range b.providers {
		if slices.Contains(p.Levels(), level) {
			return p
		}
	}
	return nil
}

func (b *Broker) Watch(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		b.look()
		_ = b.repeats.flush(false)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (b *Broker) look() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lookLocked()
}

func (b *Broker) lookLocked() {
	now := b.session()
	if now != b.state {
		cause := "session changed or Mac slept"
		if now.Locked {
			cause = "locked"
		} else if !now.Open {
			cause = "no active session"
		}
		b.endLocked(cause)
	}
	b.state = now
	if !b.until.IsZero() && !time.Now().Round(0).Before(b.until.Round(0)) {
		b.endLocked("expired")
	}
}

func (b *Broker) End(cause string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.endLocked(cause)
}

func (b *Broker) Stop() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.stopped = true
	b.endLocked("service stopped")
	_ = b.repeats.flush(true)
}

func (b *Broker) endLocked(cause string) {
	if b.cancel != nil {
		b.cancel()
	}
	if b.run == nil {
		return
	}
	run, level := b.run, b.level
	b.run, b.level, b.until = nil, "", time.Time{}
	b.timer.Stop()
	run.Stop()
	_ = b.store.Record("ended", level, Row{"cause": cause})
}

func (b *Broker) Status() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lookLocked()
	if b.run == nil {
		return "closed"
	}
	return b.level + " until " + b.until.UTC().Format(time.RFC3339)
}

func (b *Broker) begin(level string, asked *int, reason string, revoke bool) (context.Context, Provider, int, error) {
	settings, err := b.store.Settings()
	if err != nil {
		return nil, nil, 0, errors.New("settings are missing or invalid")
	}
	limit, known := settings.Levels[level]
	p := b.provider(level)
	if !known || p == nil {
		return nil, nil, 0, errors.New("unknown access level")
	}
	if p.NeedsLive() && !settings.Live && !revoke {
		return nil, nil, 0, errors.New("live use is off")
	}
	minutes, ok := limit.Minutes(asked)
	if !revoke && (!ok || reason == "") {
		return nil, nil, 0, fmt.Errorf("give a reason and 1 to %d minutes", limit.Maximum)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lookLocked()
	if time.Since(b.refused) >= b.rest {
		b.refusals = 0
	}
	switch {
	case b.stopped:
		return nil, nil, 0, errors.New("the service is stopping")
	case !b.state.Open:
		return nil, nil, 0, errors.New("the Mac is locked or another user is active")
	case b.cancel != nil:
		return nil, nil, 0, errors.New("another request is waiting")
	case b.run != nil && !revoke:
		return nil, nil, 0, errors.New("access is already open; end it first")
	case b.refusals >= refusalLimit:
		return nil, nil, 0, errors.New("refused three times; wait an hour to ask again")
	case time.Now().Before(b.next):
		return nil, nil, 0, errors.New("wait a minute between requests")
	}
	if revoke {
		b.endLocked("revoke")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	b.cancel = cancel
	return ctx, p, minutes, nil
}

func (b *Broker) saved(level string) (record, error) {
	data, err := b.store.Read("sealed-" + level)
	if err != nil {
		return record{}, errors.New("not signed in for this level")
	}
	return readRecord(data)
}

func (b *Broker) ask(ctx context.Context, level, text string, saved record) ([]byte, error) {
	key, err := b.prompter.Open(ctx, level, text, saved.Key)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.next = time.Now().Add(b.gap)
	if err != nil {
		b.refusals++
		b.refused = time.Now()
		return nil, errors.New("not approved")
	}
	b.refusals = 0
	b.lookLocked()
	if err := ctx.Err(); err != nil {
		clear(key)
		return nil, err
	}
	return saved.unlock(level, key)
}

func (b *Broker) finish() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.cancel()
	b.cancel = nil
}

func (b *Broker) refuse(event, level string, err error) error {
	_ = b.store.Record("refused", level, Row{"request": event, "why": err.Error()})
	return err
}

func (b *Broker) refuseUnasked(event, level string, err error) error {
	if b.provider(level) == nil {
		level = ""
	}
	_ = b.repeats.record("refused", level, Row{"request": event, "why": err.Error()})
	return err
}

func (b *Broker) Request(level, reason string, asked *int) error {
	reason = Clean(reason)
	ctx, p, minutes, err := b.begin(level, asked, reason, false)
	if err != nil {
		return b.refuseUnasked("request", level, err)
	}
	defer b.finish()
	saved, err := b.saved(level)
	if err != nil {
		return b.refuseUnasked("request", level, err)
	}
	if err := b.open(ctx, p, level, reason, minutes, saved); err != nil {
		return b.refuse("request", level, err)
	}
	return nil
}

func (b *Broker) open(ctx context.Context, p Provider, level, reason string, minutes int, saved record) error {
	if err := b.store.Record("asked", level, Row{"minutes": minutes}); err != nil {
		return errors.New("the log cannot be written")
	}
	secret, err := b.ask(ctx, level, requestText(level, minutes, reason), saved)
	if err != nil {
		return err
	}
	started := time.Now()
	access, err := p.Open(ctx, level, secret)
	if err != nil {
		return errors.New("the provider refused the credential")
	}
	until := started.Add(min(time.Duration(minutes)*time.Minute, access.Life))
	run, err := access.Start(ctx, until, func(row Row) error {
		write := b.store.Record
		if row["decision"] == "deny" {
			write = b.repeats.record
		}
		err := write("call", level, row)
		if err != nil {
			go b.End("log failure")
		}
		return err
	})
	if err != nil {
		return errors.New("access could not start")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lookLocked()
	if ctx.Err() != nil || b.stopped {
		run.Stop()
		return errors.New("cancelled")
	}
	b.run, b.level, b.until = run, level, until
	b.timer = time.AfterFunc(time.Until(until), func() { b.endRun(run, "expired") })
	go func() {
		<-run.Done()
		b.endRun(run, "access stopped")
	}()
	if err := b.store.Record("approved", level, Row{"minutes": minutes, "until": until.UTC().Format(time.RFC3339)}); err != nil {
		b.endLocked("log failure")
		return errors.New("the log cannot be written")
	}
	return nil
}

func (b *Broker) endRun(run Running, cause string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.run == run {
		if !time.Now().Round(0).Before(b.until.Round(0)) {
			cause = "expired"
		}
		b.endLocked(cause)
	}
}

func (b *Broker) Revoke(level string) error {
	ctx, p, _, err := b.begin(level, nil, "", true)
	if err != nil {
		return b.refuseUnasked("revoke", level, err)
	}
	defer b.finish()
	saved, err := b.saved(level)
	if err != nil {
		return b.refuseUnasked("revoke", level, err)
	}
	if err := b.store.Record("asked to revoke", level, nil); err != nil {
		return errors.New("the log cannot be written")
	}
	secret, err := b.ask(ctx, level, p.RevokeText(), saved)
	if err != nil {
		return b.refuse("revoke", level, err)
	}
	if err := p.Revoke(ctx, secret); err != nil {
		return b.refuse("revoke", level, errors.New("the provider did not confirm; nothing was removed"))
	}
	for _, name := range p.Levels() {
		_ = b.store.Remove("sealed-" + name)
	}
	return b.store.Record("revoked", level, nil)
}

func (b *Broker) Enroll(ctx context.Context, level string, secret []byte) error {
	settings, err := b.store.Settings()
	if err != nil {
		return err
	}
	p := b.provider(level)
	if p == nil {
		return errors.New("unknown access level")
	}
	if p.NeedsLive() && !settings.Live {
		return errors.New("live use is off")
	}
	if err := p.Check(level, secret); err != nil {
		return err
	}
	sealed, err := lock(level, secret, func(key []byte) ([]byte, error) { return b.prompter.Seal(ctx, level, key) })
	if err != nil {
		return errors.New("the credential could not be sealed")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.level == level {
		b.endLocked("credential replaced")
	}
	if err := b.store.Write("sealed-"+level, sealed); err != nil {
		return err
	}
	return b.store.Record("enrolled", level, nil)
}

func (b *Broker) SetLive(on bool) error {
	settings, err := b.store.Settings()
	if err != nil {
		return err
	}
	settings.Live = on
	if !on {
		b.End("live use turned off")
	}
	if err := b.store.SaveSettings(settings); err != nil {
		return err
	}
	return b.store.Record("live", "", Row{"on": on})
}
