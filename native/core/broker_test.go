package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeRun struct {
	once sync.Once
	done chan struct{}
}

func (f *fakeRun) Stop()                   { f.once.Do(func() { close(f.done) }) }
func (f *fakeRun) Done() <-chan struct{}   { return f.done }
func (f *fakeRun) Logged() <-chan struct{} { return f.done }

type fakeProvider struct {
	life    time.Duration
	run     *fakeRun
	revokes int
	fail    error
	live    bool
	record  func(Row) error
}

func (f *fakeProvider) Levels() []string           { return []string{"sample-read", "sample-write"} }
func (f *fakeProvider) NeedsLive() bool            { return f.live }
func (f *fakeProvider) RevokeText() string         { return "Cancel everything" }
func (f *fakeProvider) Check(string, []byte) error { return nil }
func (f *fakeProvider) Revoke(context.Context, []byte) error {
	f.revokes++
	return f.fail
}
func (f *fakeProvider) Open(_ context.Context, _ string, secret []byte) (Access, error) {
	if string(secret) != "opened" {
		return Access{}, errors.New("wrong secret")
	}
	return Access{Life: f.life, Start: func(_ context.Context, _ time.Time, record func(Row) error) (Running, error) {
		f.run = &fakeRun{done: make(chan struct{})}
		f.record = record
		return f.run, nil
	}}, nil
}

type fakePrompter struct {
	prompts []string
	refuse  bool
	seals   int
	open    func(key []byte) []byte
	wait    chan struct{}
}

func (f *fakePrompter) Open(ctx context.Context, _, text string, sealed []byte) ([]byte, error) {
	f.prompts = append(f.prompts, text)
	if f.wait != nil {
		select {
		case <-f.wait:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	key, ok := bytes.CutPrefix(sealed, []byte("sealed:"))
	if f.refuse || !ok {
		return nil, errors.New("refused")
	}
	if f.open != nil {
		return f.open(key), nil
	}
	return bytes.Clone(key), nil
}

func (f *fakePrompter) Seal(_ context.Context, _ string, key []byte) ([]byte, error) {
	f.seals++
	return append([]byte("sealed:"), key...), nil
}

type rig struct {
	*Broker
	t        *testing.T
	store    *Store
	prompter *fakePrompter
	provider *fakeProvider
	mu       sync.Mutex
	now      State
}

func (r *rig) set(s State) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.now = s
}

func (r *rig) log() string {
	r.journal.settle(context.Background())
	data, err := os.ReadFile(r.store.Path("audit.jsonl"))
	if err != nil {
		r.t.Fatal(err)
	}
	return string(data)
}

var unlocked = State{Open: true, ID: "1"}

func newRig(t *testing.T) *rig {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(dir, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, store: store, prompter: &fakePrompter{}, provider: &fakeProvider{life: time.Hour}, now: unlocked}
	limits := map[string]Limit{"sample-read": {60, 60}, "sample-write": {3, 5}}
	if err := store.SaveSettings(Settings{UID: 501, Levels: limits}); err != nil {
		t.Fatal(err)
	}
	r.Broker = NewBroker(store, r.prompter, func() State { r.mu.Lock(); defer r.mu.Unlock(); return r.now }, r.provider)
	r.gap = 0
	for name := range limits {
		if err := r.Enroll(context.Background(), name, []byte("opened")); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func (r *rig) open() {
	r.t.Helper()
	if err := r.Request("sample-read", "reason", nil); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) waitForPrompt() {
	for {
		r.Broker.mu.Lock()
		waiting := r.cancel != nil
		r.Broker.mu.Unlock()
		if waiting {
			return
		}
		time.Sleep(time.Millisecond)
	}
}

func closed(r *fakeRun) bool {
	select {
	case <-r.done:
		return true
	default:
		return false
	}
}

func TestStoreMustBelongToRoot(t *testing.T) {
	dir := t.TempDir()
	if _, err := OpenStore(dir, 0); err == nil {
		t.Fatal("accepted a folder an agent owns")
	}
	r := newRig(t)
	if err := os.Chmod(r.store.Path("sealed-sample-read"), 0o644); err != nil {
		t.Fatal(err)
	}
	if r.Request("sample-read", "reason", nil) == nil || len(r.prompter.prompts) != 0 {
		t.Fatal("used a sealed file others can read")
	}
	if err := os.Chmod(r.store.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(r.store.dir, os.Getuid()); err == nil {
		t.Fatal("accepted a folder others can open")
	}
}

func TestAgentsCannotEnroll(t *testing.T) {
	r := newRig(t)
	dir, err := os.MkdirTemp("/tmp", "ap")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	listen := func(name string, users []int, verbs []string) string {
		path := filepath.Join(dir, name)
		l, err := Listen(path, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go r.Serve(l, users, verbs)
		return path
	}
	me := os.Getuid()
	agent := listen("agent", []int{me, 0}, AgentVerbs)
	admin := listen("admin", []int{0}, AdminVerbs)
	before, _ := r.store.Read("sealed-sample-read")
	seals := r.prompter.seals
	for _, verb := range []string{"enroll", "live", "serve", "signin", "Status", ""} {
		if reply, err := Send(agent, Message{Verb: verb, Level: "sample-read", Secret: []byte("planted"), On: true}); err != nil || reply.OK {
			t.Fatal("agent socket accepted", verb)
		}
	}
	if reply, err := Send(admin, Message{Verb: "enroll", Level: "sample-read", Secret: []byte("planted")}); err == nil || reply.OK {
		t.Fatal("admin socket served an ordinary user")
	}
	if after, _ := r.store.Read("sealed-sample-read"); string(after) != string(before) || r.prompter.seals != seals {
		t.Fatal("something was sealed")
	}
	if reply, err := Send(agent, Message{Verb: "status"}); err != nil || !reply.OK || reply.Text != "closed" {
		t.Fatal("status failed", reply, err)
	}
	if reply, err := Send(listen("other", []int{0, 502}, AgentVerbs), Message{Verb: "status"}); err == nil || reply.OK {
		t.Fatal("another user was served")
	}
}

func TestEndsWithinSecondsOfLock(t *testing.T) {
	for name, state := range map[string]State{"locked": {Locked: true}, "check failed or other user": {}, "slept or switched back": {Open: true, ID: "2"}} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			ctx, stop := context.WithCancel(context.Background())
			defer stop()
			go r.Watch(ctx)
			r.open()
			run := r.provider.run
			time.Sleep(1200 * time.Millisecond)
			if closed(run) {
				t.Fatal("closed early")
			}
			r.set(state)
			select {
			case <-run.done:
			case <-time.After(1500 * time.Millisecond):
				t.Fatal("still open")
			}
			r.set(State{Open: true, ID: "3"})
			if r.Status() != "closed" {
				t.Fatal("reopened")
			}
		})
	}
}

func TestLockCancelsWaitingPrompt(t *testing.T) {
	r := newRig(t)
	r.prompter.wait = make(chan struct{})
	result := make(chan error)
	go func() { result <- r.Request("sample-read", "reason", nil) }()
	r.waitForPrompt()
	if err := r.Request("sample-write", "reason", nil); err == nil || err.Error() != "another request is waiting" {
		t.Fatal(err)
	}
	r.set(State{Locked: true})
	r.look()
	if err := <-result; err == nil || r.provider.run != nil {
		t.Fatal("opened after a lock")
	}
}

func TestLockDuringApprovalNeverOpens(t *testing.T) {
	r := newRig(t)
	r.prompter.wait = make(chan struct{})
	result := make(chan error)
	go func() { result <- r.Request("sample-read", "reason", nil) }()
	r.waitForPrompt()
	r.set(State{Locked: true})
	close(r.prompter.wait)
	if err := <-result; err == nil || r.provider.run != nil {
		t.Fatal("opened after a lock")
	}
}

func TestLogFailureEndsAccess(t *testing.T) {
	r := newRig(t)
	r.open()
	path := r.store.Path("audit.jsonl")
	if err := errors.Join(os.Remove(path), os.Mkdir(path, 0o700)); err != nil {
		t.Fatal(err)
	}
	if r.provider.record(Row{"tool": "x"}) == nil {
		t.Fatal("log failure was hidden")
	}
	select {
	case <-r.provider.run.done:
	case <-time.After(time.Second):
		t.Fatal("still open without a log")
	}
	if r.Request("sample-read", "reason", nil) == nil {
		t.Fatal("opened without a log")
	}
}

func TestBlockedLogDoesNotHang(t *testing.T) {
	r := newRig(t)
	path := r.store.Path("audit.jsonl")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("/usr/bin/mkfifo", "-m", "600", path).CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	done := make(chan error, 1)
	go func() { done <- r.Request("sample-read", "reason", nil) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("opened without a log")
		}
	case <-time.After(time.Second):
		t.Fatal("hung on the log")
	}
}

func TestStopsAskingAfterThreeRefusals(t *testing.T) {
	r := newRig(t)
	r.prompter.refuse = true
	for range 20 {
		if r.Request("sample-read", "reason", nil) == nil || r.Revoke("sample-read") == nil {
			t.Fatal("opened")
		}
	}
	if len(r.prompter.prompts) != 3 {
		t.Fatal("prompts:", len(r.prompter.prompts))
	}
	for _, s := range []State{{}, unlocked, {Locked: true}, unlocked, {Open: true, ID: "2"}} {
		r.set(s)
		r.look()
		_ = r.Request("sample-read", "reason", nil)
	}
	if len(r.prompter.prompts) != 3 {
		t.Fatal("asked again after a lock")
	}
	r.rest = 0
	_ = r.Request("sample-read", "reason", nil)
	r.rest = refusalRest
	_ = r.Request("sample-read", "reason", nil)
	r.prompter.refuse = false
	r.open()
	r.End("ended by request")
	r.prompter.refuse = true
	for range 5 {
		_ = r.Request("sample-read", "reason", nil)
	}
	if len(r.prompter.prompts) != 9 {
		t.Fatal("wrong count after a wait and an approval", len(r.prompter.prompts))
	}
}

func TestOneMinuteBetweenPrompts(t *testing.T) {
	r := newRig(t)
	r.gap = time.Minute
	r.prompter.refuse = true
	_ = r.Request("sample-read", "reason", nil)
	_ = r.Request("sample-read", "reason", nil)
	if len(r.prompter.prompts) != 1 {
		t.Fatal("no pause")
	}
}

func TestStopIsImmediateWithIdleClient(t *testing.T) {
	r := newRig(t)
	r.open()
	dir, err := os.MkdirTemp("/tmp", "ap")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	l, err := Listen(filepath.Join(dir, "s"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go r.Serve(l, []int{os.Getuid()}, AgentVerbs)
	idle, err := net.Dial("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	r.Stop()
	if !closed(r.provider.run) || time.Since(start) > 200*time.Millisecond {
		t.Fatal("slow stop")
	}
	if r.Request("sample-read", "reason", nil) == nil {
		t.Fatal("opened while stopping")
	}
}

func TestSilentConnectionsDoNotDelayEnd(t *testing.T) {
	r := newRig(t)
	dir, err := os.MkdirTemp("/tmp", "ap")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	listen := func(name string, verbs []string) string {
		path := filepath.Join(dir, name)
		l, err := Listen(path, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go r.Serve(l, []int{os.Getuid()}, verbs)
		return path
	}
	agent, admin := listen("agent", AgentVerbs), listen("admin", AdminVerbs)
	crowd := func() []net.Conn {
		var conns []net.Conn
		for range 16 {
			c, err := net.Dial("unix", agent)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { c.Close() })
			conns = append(conns, c)
		}
		time.Sleep(50 * time.Millisecond)
		return conns
	}
	for name, path := range map[string]string{"root only": admin, "agents": agent} {
		r.open()
		crowd()
		limit := time.Second
		if path == admin {
			limit = 200 * time.Millisecond
		}
		began := time.Now()
		reply, err := Send(path, Message{Verb: "end"})
		if took := time.Since(began); err != nil || !reply.OK || !closed(r.provider.run) || took > limit {
			t.Fatal(name, reply, err, took)
		}
	}
}

func TestEndExpiryAndProviderLife(t *testing.T) {
	r := newRig(t)
	r.open()
	if !strings.HasPrefix(r.Status(), "sample-read until ") {
		t.Fatal(r.Status())
	}
	if r.Request("sample-write", "reason", nil) == nil {
		t.Fatal("two grants")
	}
	r.End("ended by request")
	if !closed(r.provider.run) || r.Status() != "closed" {
		t.Fatal("still open")
	}
	r.provider.life = 100 * time.Millisecond
	r.open()
	select {
	case <-r.provider.run.done:
	case <-time.After(time.Second):
		t.Fatal("outlived the token")
	}
	for range 100 {
		if strings.Contains(r.log(), `"expired"`) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal(r.log())
}

func TestLimits(t *testing.T) {
	r := newRig(t)
	r.prompter.refuse = true
	for _, n := range []int{6, 0, -1} {
		_ = r.Request("sample-write", "reason", &n)
	}
	_ = r.Request("sample-write", "\n\x00 ", nil)
	_ = r.Request("unknown", "reason", nil)
	if len(r.prompter.prompts) != 0 {
		t.Fatal("prompted for an invalid request")
	}
	_ = r.Request("sample-write", "a\n\x00\u202e"+strings.Repeat("b", 500), nil)
	text := r.prompter.prompts[0]
	if !strings.Contains(text, "Sample write for 3 min") || !strings.Contains(text, "Untrusted") || strings.ContainsAny(text, "\n\x00\u202e") || len(text) > 200 {
		t.Fatal(text)
	}
	for _, bad := range []string{`{"uid":501,"live":false,"levels":{"a-b":{"default":1,"maximum":61}}}`, `{"uid":0,"live":false,"levels":{"a-b":{"default":1,"maximum":6}}}`, `{"uid":501,"levels":{"a-b":{"default":7,"maximum":6}}}`, `{}`, `{"extra":1}`} {
		if err := r.store.Write("settings.json", []byte(bad)); err != nil {
			t.Fatal(err)
		}
		if _, err := r.store.Settings(); err == nil {
			t.Fatal("accepted", bad)
		}
	}
}

func TestRevokeRemovesEverythingOnlyWhenConfirmed(t *testing.T) {
	r := newRig(t)
	r.open()
	r.provider.fail = errors.New("no")
	if r.Revoke("sample-read") == nil || !closed(r.provider.run) {
		t.Fatal("unconfirmed revoke")
	}
	if _, err := r.store.Read("sealed-sample-write"); err != nil {
		t.Fatal("removed too early")
	}
	r.provider.fail = nil
	if err := r.Revoke("sample-read"); err != nil {
		t.Fatal(err)
	}
	for _, name := range r.provider.Levels() {
		if _, err := r.store.Read("sealed-" + name); err == nil {
			t.Fatal("left", name)
		}
	}
	if r.prompter.prompts[len(r.prompter.prompts)-1] != "Cancel everything" {
		t.Fatal("wrong prompt")
	}
}

func TestPromptTextStaysOnItsLine(t *testing.T) {
	for given, want := range map[string]string{
		"find the invoice from May":                                      "find the invoice from May",
		"r\u00e9sum\u00e9 \u201cdraft\u201d":                             "r\u00e9sum\u00e9 \u201cdraft\u201d",
		"\u8bf7\u6c42 \uc694\uccad \u0437\u0430\u043f\u0440\u043e\u0441": "\u8bf7\u6c42 \uc694\uccad \u0437\u0430\u043f\u0440\u043e\u0441",
		"a" + strings.Repeat("\u0335\u0301\u20dd\u0489", 40) + "b":       "ab",
		"a\ufe0f\U000e0100b":                                             "ab",
		"a\u2028b\r\n\tc\u202ed":                                         "a b c d",
		"a\u200bb\u3164c":                                                "a b?c",
		"\ufdfd \u2e3b \U00012031 \U0001f468 \u0e01 \u1112\u1161":        "? ? ? ? ? ??",
		"\xff": "?",
	} {
		if got := Clean(given); got != want {
			t.Errorf("%+q became %+q, not %+q", given, got, want)
		}
	}
}

func TestRepeatedRefusalsShareOneLine(t *testing.T) {
	r := newRig(t)
	lines := func() int { return strings.Count(r.log(), "\n") }
	if err := r.store.Remove("sealed-sample-write"); err != nil {
		t.Fatal(err)
	}
	before := lines()
	for range 500 {
		_ = r.Request("unknown", "reason", nil)
		_ = r.Request("sample-write", "reason", nil)
		_ = r.Revoke("sample-write")
	}
	if added := lines() - before; added != 3 {
		t.Fatal("lines added:", added)
	}
	r.prompter.refuse = true
	for range 2 {
		_ = r.Request("sample-read", "reason", nil)
	}
	if n := strings.Count(r.log(), `"why":"not approved"`); n != 2 {
		t.Fatal("a refused prompt is missing", n)
	}
	r.prompter.refuse = false
	r.open()
	before = lines()
	for range 500 {
		if err := r.provider.record(Row{"decision": "deny", "tool": "x"}); err != nil {
			t.Fatal(err)
		}
	}
	for range 3 {
		if err := r.provider.record(Row{"decision": "allow", "tool": "x"}); err != nil {
			t.Fatal(err)
		}
	}
	if added := lines() - before; added != 4 {
		t.Fatal("lines added for calls:", added)
	}
	r.repeats.window = 0
	r.repeats.mu.Lock()
	kinds := len(r.repeats.seen)
	r.repeats.mu.Unlock()
	before = lines()
	if r.repeats.flush(false); lines()-before != kinds {
		t.Fatal(kinds, r.log())
	}
	if n := strings.Count(r.log(), `"repeats":499`); n != 4 {
		t.Fatal("wrong counts", r.log())
	}
	before = lines()
	if r.repeats.flush(true); lines() != before {
		t.Fatal("counted twice")
	}
}

func TestManyKindsOfRefusalStayWithinTheLimit(t *testing.T) {
	r := newRig(t)
	before := strings.Count(r.log(), "\n")
	for n := range 5000 {
		if err := r.repeats.record("refused", "", Row{"why": n}); err != nil {
			t.Fatal(err)
		}
	}
	r.Stop()
	if added := strings.Count(r.log(), "\n") - before; added != repeatKinds+2 || !strings.Contains(r.log(), `"repeats":4979`) {
		t.Fatal(added)
	}
}

func TestLiveSwitch(t *testing.T) {
	r := newRig(t)
	r.provider.live = true
	if r.Request("sample-read", "reason", nil) == nil || r.Enroll(context.Background(), "sample-read", nil) == nil || len(r.prompter.prompts) != 0 {
		t.Fatal("live while off")
	}
	if err := r.SetLive(true); err != nil {
		t.Fatal(err)
	}
	r.open()
	if err := r.SetLive(false); err != nil || !closed(r.provider.run) {
		t.Fatal("still open")
	}
}

func TestLogHasNoSecretsOrReasons(t *testing.T) {
	r := newRig(t)
	if err := r.Request("sample-read", "reason-canary", nil); err != nil {
		t.Fatal(err)
	}
	r.End("ended by request")
	_ = r.Request("level-canary", "reason-canary", nil)
	log := r.log()
	if strings.Contains(log, "canary") || strings.Contains(log, "opened") {
		t.Fatal(log)
	}
	for line := range strings.Lines(log) {
		if !json.Valid([]byte(line)) {
			t.Fatal(line)
		}
	}
}

func TestSavedSignInsAreBoundToTheirKeyAndLevel(t *testing.T) {
	r := newRig(t)
	read, _ := r.store.Read("sealed-sample-read")
	write, _ := r.store.Read("sealed-sample-write")
	a, errA := readRecord(read)
	b, errB := readRecord(write)
	if errA != nil || errB != nil || bytes.Equal(a.Key, b.Key) || bytes.Contains(read, []byte("opened")) {
		t.Fatal("keys are shared or the secret is readable")
	}
	if err := r.store.Write("sealed-sample-read", write); err != nil {
		t.Fatal(err)
	}
	if r.Request("sample-read", "reason", nil) == nil {
		t.Fatal("opened another level's sign-in")
	}
	if err := r.store.Write("sealed-sample-read", read); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{nil, []byte("yes"), make([]byte, keySize)} {
		r.prompter.open = func([]byte) []byte { return bad }
		if r.Request("sample-read", "reason", nil) == nil {
			t.Fatal("opened with the wrong key")
		}
	}
	r.prompter.open = nil
	r.open()
}

func TestMalformedMessages(t *testing.T) {
	r := newRig(t)
	dir, err := os.MkdirTemp("/tmp", "ap")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "s")
	l, err := Listen(path, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go r.Serve(l, []int{os.Getuid()}, AgentVerbs)
	for _, text := range []string{"{}\n", "[]\n", "null\n", `{"verb":"status","x":1}` + "\n", `{"verb":"status"}{"verb":"end"}` + "\n", strings.Repeat("a", 40000) + "\n"} {
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(c, text)
		data, _ := io.ReadAll(c)
		c.Close()
		if strings.Contains(string(data), `"ok":true`) {
			t.Fatal("accepted", text[:20])
		}
	}
}

func TestRealSessionCanBeRead(t *testing.T) {
	s := ReadSession(os.Getuid())
	if s.Open == s.Locked || s.Open && s.ID == "" {
		t.Skipf("no usable session here: %+v", s)
	}
	if other := ReadSession(os.Getuid() + 1); other.Open {
		t.Fatal("open for the wrong user")
	}
}
