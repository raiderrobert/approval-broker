package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"approval/core"
	"approval/mcpproxy"
)

type yes struct{}

func (yes) Open(_ context.Context, _, _ string, sealed []byte) ([]byte, error) {
	return bytes.Clone(sealed), nil
}

func (yes) Seal(_ context.Context, _ string, key []byte) ([]byte, error) {
	return bytes.Clone(key), nil
}

type trialRig struct {
	*core.Broker
	t     *testing.T
	trial trial
	store *core.Store
	mu    sync.Mutex
	state core.State
}

func (r *trialRig) set(s core.State) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.state = s
}

func newTrialRig(t *testing.T, limit core.Limit) *trialRig {
	t.Helper()
	proxy, err1 := filepath.Abs("../dist/approval-proxy")
	program, err2 := filepath.Abs("../dist/approval")
	l, err3 := net.Listen("tcp4", "127.0.0.1:0")
	dir := t.TempDir()
	if err := errors.Join(err1, err2, err3, os.Chmod(dir, 0o700)); err != nil {
		t.Fatal(err)
	}
	r := &trialRig{t: t, trial: newTrial(mcpproxy.Launcher{Program: proxy}, program), state: core.State{Open: true, ID: "1"}}
	r.trial.port = l.Addr().(*net.TCPAddr).Port
	l.Close()
	store, err := core.OpenStore(dir, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	r.store = store
	if err := store.SaveSettings(core.Settings{UID: 501, Levels: map[string]core.Limit{"trial": limit}}); err != nil {
		t.Fatal(err)
	}
	r.Broker = core.NewBroker(store, yes{}, func() core.State { r.mu.Lock(); defer r.mu.Unlock(); return r.state }, r.trial)
	t.Cleanup(r.Stop)
	if err := r.Enroll(context.Background(), "trial", []byte(trialSecret)); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *trialRig) open() {
	r.t.Helper()
	if _, err := callTrial(r.trial.port); err == nil {
		r.t.Fatal("worked before approval")
	}
	if err := r.Request("trial", "testing", nil); err != nil {
		r.t.Fatal(err)
	}
	if text, err := callTrial(r.trial.port); err != nil || !strings.Contains(text, trialAnswer) {
		r.t.Fatal(text, err)
	}
}

func (r *trialRig) closes(within time.Duration) {
	r.t.Helper()
	for end := time.Now().Add(within); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if _, err := callTrial(r.trial.port); err != nil {
			return
		}
	}
	r.t.Fatal("the test call still works")
}

func TestTrialCallWorksOnlyWhileOpen(t *testing.T) {
	for name, state := range map[string]core.State{"lock": {Locked: true}, "sleep": {Open: true, ID: "2"}, "another user": {}} {
		t.Run(name, func(t *testing.T) {
			r := newTrialRig(t, core.Limit{Default: 5, Maximum: 60})
			ctx, stop := context.WithCancel(context.Background())
			defer stop()
			go r.Watch(ctx)
			r.open()
			r.set(state)
			r.closes(1500 * time.Millisecond)
		})
	}
	t.Run("end", func(t *testing.T) {
		r := newTrialRig(t, core.Limit{Default: 5, Maximum: 60})
		r.open()
		r.End("ended by request")
		r.closes(100 * time.Millisecond)
	})
}

func TestTrialCallDoesNotCheckTheLockItself(t *testing.T) {
	r := newTrialRig(t, core.Limit{Default: 5, Maximum: 60})
	r.open()
	r.set(core.State{Locked: true})
	if _, err := callTrial(r.trial.port); err != nil {
		t.Fatal("the test call closed access by itself")
	}
	if r.Status() != "closed" {
		t.Fatal("status did not check the lock")
	}
}

func TestTrialEndsAtTheTimeLimit(t *testing.T) {
	r := newTrialRig(t, core.Limit{Default: 5, Maximum: 60})
	access, err := r.trial.Open(context.Background(), "trial", []byte(trialSecret))
	if err != nil {
		t.Fatal(err)
	}
	run, err := access.Start(context.Background(), time.Now().Add(time.Second), func(core.Row) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer run.Stop()
	if _, err := callTrial(r.trial.port); err != nil {
		t.Fatal(err)
	}
	r.closes(1200 * time.Millisecond)
}

func TestTrialRefusesTheWrongSecret(t *testing.T) {
	r := newTrialRig(t, core.Limit{Default: 5, Maximum: 60})
	access, err := r.trial.Open(context.Background(), "trial", []byte("another-made-up-secret"))
	if err != nil {
		t.Fatal(err)
	}
	run, err := access.Start(context.Background(), time.Now().Add(5*time.Second), func(core.Row) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer run.Stop()
	if text, err := callTrial(r.trial.port); err == nil {
		t.Fatal("worked with the wrong secret", text)
	}
}

func TestSelfTest(t *testing.T) {
	if err := newTrialRig(t, core.Limit{Default: 5, Maximum: 60}).trial.selfTest(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestStopSignalEndsAccessAtOnceWithIdleClient(t *testing.T) {
	r := newTrialRig(t, core.Limit{Default: 5, Maximum: 60})
	dir, err := os.MkdirTemp("/tmp", "ap")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	agent, err1 := core.Listen(filepath.Join(dir, "agent"), agentMode)
	admin, err2 := core.Listen(filepath.Join(dir, "admin"), adminMode)
	if err := errors.Join(err1, err2); err != nil {
		t.Fatal(err)
	}
	for name, mode := range map[string]os.FileMode{"agent": 0o666, "admin": 0o600} {
		if info, err := os.Stat(filepath.Join(dir, name)); err != nil || info.Mode().Perm() != mode {
			t.Fatal(name, info, err)
		}
	}
	stopped := make(chan error, 1)
	go func() { stopped <- host(r.store, r.Broker, os.Getuid(), admin, agent) }()
	if reply, err := core.Send(filepath.Join(dir, "agent"), core.Message{Verb: "status"}); err != nil || !reply.OK {
		t.Fatal(reply, err)
	}
	r.open()
	idle, err := net.Dial("unix", filepath.Join(dir, "agent"))
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	r.closes(500 * time.Millisecond)
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("the service did not stop")
	}
}

func TestTrialCallAcceptsOnlyItsOwnAnswer(t *testing.T) {
	var followed atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		followed.Store(true)
		_, _ = io.WriteString(w, `{"result":{"content":[{"text":"`+trialAnswer+`"}]}}`)
	}))
	defer other.Close()
	first := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer first.Close()
	port := first.Listener.Addr().(*net.TCPAddr).Port
	if text, err := callTrial(port); err == nil || errors.Is(err, errClosed) || followed.Load() {
		t.Fatal("followed a redirect", text, err)
	}
	if stillClosed(port) == nil {
		t.Fatal("an answering port counted as closed")
	}
	first.Close()
	if err := stillClosed(port); err != nil {
		t.Fatal(err)
	}
}
