package google

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"approval/core"
	"approval/mcpproxy"
)

type approver struct{ seen [][]byte }

func (a *approver) Open(_ context.Context, level, text string, sealed []byte) ([]byte, error) {
	key := bytes.TrimPrefix(sealed, []byte("sealed:"))
	a.seen = append(a.seen, []byte(level+text), bytes.Clone(sealed), bytes.Clone(key))
	return bytes.Clone(key), nil
}

func (a *approver) Seal(_ context.Context, level string, key []byte) ([]byte, error) {
	sealed := append([]byte("sealed:"), key...)
	a.seen = append(a.seen, []byte(level), bytes.Clone(key), sealed)
	return sealed, nil
}

func (a *approver) check(t *testing.T) {
	t.Helper()
	if len(a.seen) != 6 || len(a.seen[1]) != 32 || len(a.seen[5]) != 32 {
		t.Fatal("the prompt program handled something other than one key", a.seen)
	}
	for _, data := range a.seen {
		for _, secret := range []string{"fake-refresh-token", "fake-secret", "fake-access-token"} {
			for _, form := range []string{secret, base64.StdEncoding.EncodeToString([]byte(secret))[:12]} {
				if bytes.Contains(data, []byte(form)) {
					t.Fatal("the prompt program saw", secret)
				}
			}
		}
	}
}

func TestTokenStaysInTheServiceAndAccessEndsAtLock(t *testing.T) {
	_, p := newFake(t)
	program, err := filepath.Abs("../../dist/approval-proxy")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	auth := []string{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		mu.Lock()
		auth = append(auth, r.Header.Get("Authorization"))
		mu.Unlock()
		var q struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.Unmarshal(data, &q)
		if q.ID == nil {
			w.WriteHeader(202)
			return
		}
		result := map[string]any{"content": []any{map[string]any{"type": "text", "text": "made-up mail"}}}
		meta := map[string]any{"name": "fake", "version": "1"}
		tools := map[string]any{"tools": map[string]any{}}
		switch q.Method {
		case "initialize":
			result = map[string]any{"protocolVersion": "2025-11-25", "serverInfo": meta, "capabilities": tools}
		case "server/discover":
			result = map[string]any{"resultType": "complete", "supportedVersions": []string{"2026-07-28"}, "serverInfo": meta, "capabilities": tools, "ttlMs": 0, "cacheScope": "private"}
		case "tools/list":
			result = map[string]any{"resultType": "complete", "ttlMs": 0, "cacheScope": "private", "tools": []any{map[string]any{"name": "get_message", "inputSchema": map[string]any{"type": "object"}}}}
		case "tools/call":
			result["resultType"] = "complete"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": result})
	}))
	defer upstream.Close()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p.port = l.Addr().(*net.TCPAddr).Port
	l.Close()
	p.Launcher = mcpproxy.Launcher{Program: program, Loopback: true}
	p.upstream = func(string) string { return upstream.URL + "/mcp/v1" }

	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := core.OpenStore(dir, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveSettings(core.Settings{UID: 501, Live: true, Levels: map[string]core.Limit{"gmail-read": {Default: 1, Maximum: 60}}}); err != nil {
		t.Fatal(err)
	}
	person := &approver{}
	state := core.State{Open: true, ID: "1"}
	b := core.NewBroker(store, person, func() core.State { mu.Lock(); defer mu.Unlock(); return state }, p)
	defer b.Stop()
	if err := b.Enroll(context.Background(), "gmail-read", sealedSecret); err != nil {
		t.Fatal(err)
	}
	if err := b.Request("gmail-read", "test", nil); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go b.Watch(ctx)
	link := fmt.Sprintf("http://127.0.0.1:%d/gmail-read", p.port)
	call := func() int {
		res, err := http.Post(link, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_message","arguments":{}}}`))
		if err != nil {
			return 0
		}
		defer res.Body.Close()
		return res.StatusCode
	}
	if code := call(); code != 200 {
		t.Fatal(code)
	}
	mu.Lock()
	if auth[0] != "Bearer fake-access-token" {
		t.Fatal("wrong token")
	}
	mu.Unlock()
	person.check(t)
	saved, err := store.Read("sealed-gmail-read")
	if err != nil || bytes.Contains(saved, []byte("fake-refresh-token")) {
		t.Fatal("the saved sign-in is readable")
	}
	if file := os.Getenv("HOLD_FILE"); file != "" {
		_ = os.WriteFile(file, []byte(link), 0o600)
		time.Sleep(15 * time.Second)
	}
	mu.Lock()
	state = core.State{Locked: true}
	mu.Unlock()
	time.Sleep(1500 * time.Millisecond)
	if call() != 0 || b.Status() != "closed" {
		t.Fatal("still reachable after a lock")
	}
	b.Stop()
	log, err := store.Read("audit.jsonl")
	if err != nil || !strings.Contains(string(log), `"cause":"locked"`) || !strings.Contains(string(log), `"step":"sent"`) || strings.Contains(string(log), "token") {
		t.Fatal(string(log), err)
	}
}
