package mcpproxy

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"syscall"
	"time"

	"approval/core"
)

type Route struct {
	Name     string
	Port     int
	Upstream string
	Tools    []string
}

type Launcher struct {
	Program    string
	Credential *syscall.Credential
	Loopback   bool
}

type object = map[string]any

var methods = []string{"server/discover", "initialize", "notifications/initialized", "ping", "tools/list", "tools/call", "other"}

func (l Launcher) config(r Route) object {
	rules := []object{{"host": "127.0.0.1", "ports": []int{r.Port}, "paths": []string{"/" + r.Name}, "methods": []string{"POST"}}}
	tools := []object{}
	for _, t := range r.Tools {
		tools = append(tools, object{"name": t})
	}
	proxy := object{"http_listen": fmt.Sprintf("127.0.0.1:%d", r.Port), "https_listen": "127.0.0.1:0"}
	if l.Loopback {
		proxy["upstream_deny_cidrs"] = []string{}
	}
	return object{
		"dns":     object{"enabled": false},
		"tls":     object{"mode": "sni-only"},
		"proxy":   proxy,
		"metrics": object{"listen": "127.0.0.1:0"},
		"transforms": []object{
			{"name": "allowlist", "config": object{"rules": rules, "warn": false}},
			{"name": "header_allowlist", "config": object{"headers": []string{"Content-Type", "Accept", "MCP-Protocol-Version", "MCP-Session-Id"}}},
		},
		"log": object{"level": "error"},
		"mcp": object{"servers": []object{{"name": r.Name, "rules": rules, "tools": tools}}},
		"mcp_gateway": object{"routes": []object{{
			"name": r.Name, "rules": rules, "upstream": r.Upstream,
			"credentials": []object{{
				"source": object{"type": "file", "path": "/dev/fd/3"},
				"inject": object{"header": "Authorization", "formatter": "Bearer {{ .Value }}"},
			}},
		}}},
	}
}

type process struct {
	cmd     *exec.Cmd
	done    chan struct{}
	drained chan struct{}
	logged  chan struct{}
}

func (p *process) Done() <-chan struct{}   { return p.done }
func (p *process) Logged() <-chan struct{} { return p.logged }

func (p *process) Stop() {
	_ = p.cmd.Process.Kill()
	<-p.done
}

type line struct {
	Event    string `json:"event"`
	Method   string `json:"method"`
	Tool     string `json:"tool"`
	Decision string `json:"decision"`
	Status   int    `json:"status"`
}

func (l Launcher) Start(ctx context.Context, r Route, token string, until time.Time, record func(core.Row) error) (core.Running, error) {
	if !time.Now().Before(until) {
		return nil, errors.New("already expired")
	}
	input, err := json.Marshal(l.config(r))
	if err != nil {
		return nil, err
	}
	config, configIn, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer config.Close()
	defer configIn.Close()
	secret, secretIn, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer secret.Close()
	defer secretIn.Close()
	confirm, confirmIn, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer confirm.Close()
	out, outIn, err := os.Pipe()
	if err != nil {
		confirmIn.Close()
		return nil, err
	}
	defer outIn.Close()
	cmd := exec.Command(l.Program, "-config", "/dev/fd/0")
	cmd.Dir = "/"
	cmd.Stdin = config
	cmd.Stdout = outIn
	cmd.ExtraFiles = []*os.File{secret, confirm}
	cmd.Env = []string{
		"BROKER_PARENT=" + strconv.Itoa(os.Getpid()),
		"BROKER_UNTIL=" + strconv.FormatInt(until.UnixMilli(), 10),
		"BROKER_SERVICE=" + r.Name,
		fmt.Sprintf("BROKER_HOST=127.0.0.1:%d", r.Port),
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: l.Credential}
	if err := cmd.Start(); err != nil {
		return nil, errors.Join(err, out.Close(), confirmIn.Close())
	}
	p := &process{cmd: cmd, done: make(chan struct{}), drained: make(chan struct{}), logged: make(chan struct{})}
	ready := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(p.done)
		select {
		case <-p.drained:
		case <-time.After(time.Second):
		}
		close(p.logged)
	}()
	go p.read(out, confirmIn, r, ready, record)
	_, err = configIn.Write(input)
	if err == nil {
		_, err = secretIn.Write([]byte(token))
	}
	configIn.Close()
	secretIn.Close()
	if err != nil {
		p.Stop()
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	select {
	case <-ready:
		return p, nil
	case <-p.done:
		return nil, errors.New("proxy did not start")
	case <-ctx.Done():
		p.Stop()
		return nil, ctx.Err()
	}
}

func (p *process) read(out io.ReadCloser, confirm io.WriteCloser, r Route, ready chan struct{}, record func(core.Row) error) {
	defer close(p.drained)
	defer out.Close()
	defer confirm.Close()
	defer func() { _ = p.cmd.Process.Kill() }()
	started := false
	scan := bufio.NewScanner(out)
	scan.Buffer(make([]byte, 4096), 4096)
	for scan.Scan() {
		var v line
		if core.Decode(scan.Bytes(), &v) != nil {
			return
		}
		if v.Event == "ready" && !started {
			started = true
			close(ready)
			continue
		}
		if !started || v.Event != "sent" && v.Event != "done" || !slices.Contains(methods, v.Method) || v.Tool != "" && !slices.Contains(r.Tools, v.Tool) || v.Decision != "allow" && v.Decision != "deny" || v.Status < 0 || v.Status > 599 {
			return
		}
		if record(core.Row{"step": v.Event, "method": v.Method, "tool": v.Tool, "decision": v.Decision, "status": v.Status}) != nil {
			return
		}
		if v.Event == "sent" {
			if _, err := confirm.Write([]byte{1}); err != nil {
				return
			}
		}
	}
}
