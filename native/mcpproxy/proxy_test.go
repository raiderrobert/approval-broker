package mcpproxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"approval/core"
)

const token = "fictional-access-token"

func program(t *testing.T) string {
	t.Helper()
	path := os.Getenv("TEST_PROXY")
	if path == "" {
		path = "../../dist/approval-proxy"
	}
	path, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

type rig struct {
	t    *testing.T
	port int
	run  core.Running
	mu   sync.Mutex
	seen []*http.Request
	rows []core.Row
}

func (r *rig) calls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.seen)
}

func start(t *testing.T, life time.Duration) *rig {
	t.Helper()
	return startWith(t, life, nil)
}

func startWith(t *testing.T, life time.Duration, record func(core.Row) error) *rig {
	t.Helper()
	r := &rig{t: t, port: freePort(t)}
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		body, _ := io.ReadAll(q.Body)
		r.mu.Lock()
		r.seen = append(r.seen, q)
		r.mu.Unlock()
		switch {
		case strings.Contains(string(body), "upstream-error"):
			w.Header().Set("X-Error", token)
			w.WriteHeader(401)
			_, _ = io.WriteString(w, token)
		case strings.Contains(string(body), "redirect"):
			w.Header().Set("Location", "https://example.invalid/")
			w.WriteHeader(307)
		case strings.Contains(string(body), "slow"):
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			<-q.Context().Done()
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
		}
	}))
	t.Cleanup(fake.Close)
	l := Launcher{Program: program(t), Loopback: true}
	run, err := l.Start(context.Background(), Route{Name: "gmail-read", Port: r.port, Upstream: fake.URL + "/mcp/v1", Tools: []string{"get_message"}}, token, time.Now().Add(life), func(row core.Row) error {
		if record != nil {
			return record(row)
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		r.rows = append(r.rows, row)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	r.run = run
	t.Cleanup(run.Stop)
	return r
}

func body(method, tool, text string) string {
	data, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": map[string]any{"name": tool, "arguments": map[string]any{"q": text}}})
	return string(data)
}

func (r *rig) send(verb, path, data string, edit func(*http.Request)) int {
	r.t.Helper()
	q, err := http.NewRequest(verb, fmt.Sprintf("http://127.0.0.1:%d%s", r.port, path), strings.NewReader(data))
	if err != nil {
		r.t.Fatal(err)
	}
	q.Header.Set("Content-Type", "application/json")
	q.Header.Set("X-Private", "header-canary")
	if edit != nil {
		edit(q)
	}
	res, err := http.DefaultTransport.RoundTrip(q)
	if err != nil {
		return 0
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	if strings.Contains(string(out)+fmt.Sprint(res.Header), token) {
		r.t.Fatal("token returned to the caller")
	}
	return res.StatusCode
}

func TestTokenHandoffAndLog(t *testing.T) {
	r := start(t, 10*time.Second)
	for range 2 {
		if code := r.send("POST", "/gmail-read", body("tools/call", "get_message", "mail-canary"), nil); code != 200 {
			t.Fatal(code)
		}
	}
	for _, q := range r.seen {
		if q.URL.Path != "/mcp/v1" || q.Header.Get("Authorization") != "Bearer "+token || q.Header.Get("X-Private") != "" {
			t.Fatal("wrong upstream request", q.URL, q.Header)
		}
	}
	pid := r.run.(*process).cmd.Process.Pid
	ps, _ := exec.Command("/bin/ps", "eww", "-p", strconv.Itoa(pid)).Output()
	if strings.Contains(string(ps), token) {
		t.Fatal("token visible in the process list")
	}
	r.send("POST", "/gmail-read", body("tools/call", "tool-canary", "x"), nil)
	r.send("POST", "/gmail-read?q=query-canary", body("tools/call", "get_message", "x"), nil)
	r.send("POST", "/gmail-read", body("method-canary", "get_message", "x"), nil)
	r.run.Stop()
	text := fmt.Sprint(r.rows)
	if strings.Contains(text, "canary") || strings.Contains(text, token) {
		t.Fatal(text)
	}
	if len(r.rows) != 7 || r.rows[0]["step"] != "sent" || r.rows[0]["tool"] != "get_message" || r.rows[1]["status"] != 200 || r.rows[6]["decision"] != "deny" {
		t.Fatal(text)
	}
}

func TestOnlyKnownMethods(t *testing.T) {
	r := start(t, 10*time.Second)
	refused := []string{"Tools/Call", "tools/call ", "TOOLS/LIST", "resources/read", "prompts/get", "subscriptions/listen", "completion/complete", "made-up", ""}
	for _, m := range refused {
		r.send("POST", "/gmail-read", body(m, "send_message", "x"), nil)
	}
	r.send("POST", "/gmail-read", "["+body("tools/list", "", "")+","+body("prompts/get", "", "")+"]", nil)
	r.send("POST", "/gmail-read", body("tools/call", "send_message", "x"), nil)
	if r.calls() != 0 {
		t.Fatal("reached the server", r.calls())
	}
	for _, m := range []string{"server/discover", "initialize", "notifications/initialized", "ping", "tools/list"} {
		if code := r.send("POST", "/gmail-read", body(m, "", ""), nil); code != 200 {
			t.Fatal(m, code)
		}
	}
	if r.calls() != 5 {
		t.Fatal(r.calls())
	}
	r.run.Stop()
	for _, row := range r.rows[:len(refused)] {
		if row["decision"] != "deny" || row["method"] != "other" {
			t.Fatal(row)
		}
	}
}

func TestMethodHeadersComeFromTheBody(t *testing.T) {
	r := start(t, 10*time.Second)
	r.send("POST", "/gmail-read", body("tools/call", "get_message", "x"), func(q *http.Request) {
		q.Header.Set("Mcp-Method", "resources/read")
		q.Header.Set("Mcp-Name", "send_message")
	})
	if h := r.seen[0].Header; h.Get("Mcp-Method") != "tools/call" || h.Get("Mcp-Name") != "get_message" {
		t.Fatal(h)
	}
}

func TestWrongDestinations(t *testing.T) {
	r := start(t, 10*time.Second)
	good := body("tools/call", "get_message", "x")
	for _, path := range []string{"/gmail-read?", "/gmail-read?bad=1", "/%67mail-read", "/drive-read", "/"} {
		if code := r.send("POST", path, good, nil); code != 403 {
			t.Fatal(path, code)
		}
	}
	for _, edit := range []func(*http.Request){
		func(q *http.Request) { q.Header.Set("Origin", "https://untrusted.invalid") },
		func(q *http.Request) { q.Header.Set("Origin", "") },
		func(q *http.Request) { q.Host = "example.invalid" },
		func(q *http.Request) { q.Host = "127.0.0.1:1" },
		func(q *http.Request) { q.Host = fmt.Sprintf("127.0.0.1:0%d", r.port) },
	} {
		if code := r.send("POST", "/gmail-read", good, edit); code != 403 {
			t.Fatal(code)
		}
	}
	for _, verb := range []string{"GET", "PUT", "DELETE"} {
		if code := r.send(verb, "/gmail-read", "", nil); code != 405 {
			t.Fatal(verb, code)
		}
	}
	if r.calls() != 0 {
		t.Fatal("reached the server")
	}
}

func TestErrorsAndRedirectsAreHidden(t *testing.T) {
	r := start(t, 10*time.Second)
	if code := r.send("POST", "/gmail-read", body("tools/call", "get_message", "upstream-error"), nil); code != 401 {
		t.Fatal(code)
	}
	if code := r.send("POST", "/gmail-read", body("tools/call", "get_message", "redirect"), nil); code != 502 {
		t.Fatal(code)
	}
}

func TestCallCutOffByEndIsStillLogged(t *testing.T) {
	r := start(t, 10*time.Second)
	done := make(chan int)
	go func() { done <- r.send("POST", "/gmail-read", body("tools/call", "get_message", "slow"), nil) }()
	for r.calls() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	r.run.Stop()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("still streaming after the end")
	}
	if len(r.rows) == 0 || r.rows[0]["step"] != "sent" || r.rows[0]["tool"] != "get_message" {
		t.Fatal("call is missing from the log", r.rows)
	}
}

func TestDeadlineEvenIfFrozen(t *testing.T) {
	r := start(t, 1500*time.Millisecond)
	pid := r.run.(*process).cmd.Process.Pid
	_ = syscall.Kill(pid, syscall.SIGSTOP)
	time.Sleep(1700 * time.Millisecond)
	_ = syscall.Kill(pid, syscall.SIGCONT)
	select {
	case <-r.run.Done():
	case <-time.After(300 * time.Millisecond):
		t.Fatal("outlived the deadline")
	}
}

func TestOccupiedPortIsNotAccepted(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	launcher := Launcher{Program: program(t), Loopback: true}
	run, err := launcher.Start(context.Background(), Route{Name: "gmail-read", Port: l.Addr().(*net.TCPAddr).Port, Upstream: "https://127.0.0.1:1/", Tools: []string{"x"}}, token, time.Now().Add(9*time.Second), func(core.Row) error { return nil })
	if err == nil {
		run.Stop()
		t.Fatal("another program's listener was accepted")
	}
}

func TestNothingIsSentUnlessItWasRecorded(t *testing.T) {
	hang := make(chan struct{})
	defer close(hang)
	for name, record := range map[string]func(core.Row) error{
		"error": func(core.Row) error { return errors.New("disk full") },
		"hang":  func(core.Row) error { <-hang; return nil },
	} {
		t.Run(name, func(t *testing.T) {
			r := startWith(t, 20*time.Second, record)
			began := time.Now()
			if code := r.send("POST", "/gmail-read", body("tools/call", "get_message", "x"), nil); code != 0 {
				t.Fatal("answered", code)
			}
			select {
			case <-r.run.Done():
			case <-time.After(time.Second):
				t.Fatal("access stayed open")
			}
			if time.Since(began) > 3*time.Second {
				t.Fatal("slow", time.Since(began))
			}
			if r.calls() != 0 {
				t.Fatal("the call was sent without a record")
			}
		})
	}
}

func TestCallWaitsForTheRecord(t *testing.T) {
	var r *rig
	early := make(chan int, 1)
	r = startWith(t, 10*time.Second, func(row core.Row) error {
		if row["step"] == "sent" {
			time.Sleep(200 * time.Millisecond)
			early <- r.calls()
		}
		return nil
	})
	if code := r.send("POST", "/gmail-read", body("tools/call", "get_message", "x"), nil); code != 200 || r.calls() != 1 {
		t.Fatal(code, r.calls())
	}
	if <-early != 0 {
		t.Fatal("sent before it was recorded")
	}
}

func TestChild(t *testing.T) {
	port := os.Getenv("CHILD_PORT")
	if port == "" {
		t.Skip("helper for the next test")
	}
	n, _ := strconv.Atoi(port)
	run, err := (Launcher{Program: program(t)}).Start(context.Background(), Route{Name: "gmail-read", Port: n, Upstream: "https://127.0.0.1:1/", Tools: []string{"x"}}, token, time.Now().Add(20*time.Second), func(core.Row) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(os.Getenv("CHILD_FILE"), []byte(strconv.Itoa(run.(*process).cmd.Process.Pid)), 0o600)
	time.Sleep(20 * time.Second)
}

func TestProxyDiesWithTheService(t *testing.T) {
	file := filepath.Join(t.TempDir(), "pid")
	cmd := exec.Command(os.Args[0], "-test.run=^TestChild$")
	cmd.Env = append(os.Environ(), "CHILD_FILE="+file, "CHILD_PORT="+strconv.Itoa(freePort(t)))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var pid int
	for range 200 {
		data, _ := os.ReadFile(file)
		if pid, _ = strconv.Atoi(string(data)); pid > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if pid == 0 {
		t.Fatal("proxy did not start")
	}
	for range 50 {
		if syscall.Kill(pid, 0) != nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	t.Fatal("proxy survived")
}
