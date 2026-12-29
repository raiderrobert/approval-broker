package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"approval/core"
	"approval/mcpproxy"
)

const (
	trialSecret = "made-up-trial-secret"
	trialTool   = "trial_check"
	trialAnswer = "the test service received the made-up secret"
	trialPort   = 49700
)

type trial struct {
	launcher mcpproxy.Launcher
	program  string
	port     int
}

func newTrial(l mcpproxy.Launcher, program string) trial {
	l.Loopback = true
	return trial{launcher: l, program: program, port: trialPort}
}

func (trial) Levels() []string   { return []string{"trial"} }
func (trial) NeedsLive() bool    { return false }
func (trial) RevokeText() string { return "Remove the made-up trial secret." }

func (trial) Check(_ string, secret []byte) error {
	if string(secret) != trialSecret {
		return errors.New("not the trial secret")
	}
	return nil
}

func (t trial) Open(_ context.Context, level string, secret []byte) (core.Access, error) {
	token := string(secret)
	return core.Access{Life: time.Hour, Start: func(ctx context.Context, until time.Time, record func(core.Row) error) (core.Running, error) {
		service, address, err := t.respond()
		if err != nil {
			return nil, err
		}
		route := mcpproxy.Route{Name: level, Port: t.port, Upstream: "http://" + address + "/", Tools: []string{trialTool}}
		run, err := t.launcher.Start(ctx, route, token, until, record)
		if err != nil {
			service.stop()
			return nil, err
		}
		return trialRun{run, service}, nil
	}}, nil
}

func (trial) Revoke(context.Context, []byte) error { return nil }

type trialRun struct {
	core.Running
	service responder
}

func (r trialRun) Stop() {
	r.Running.Stop()
	r.service.stop()
}

type responder struct {
	cmd   *exec.Cmd
	input io.Closer
}

func (r responder) stop() {
	_ = r.input.Close()
	_ = r.cmd.Process.Kill()
	_ = r.cmd.Wait()
}

func (t trial) respond() (responder, string, error) {
	cmd := exec.Command(t.program, "responder")
	cmd.Dir = "/"
	cmd.Env = []string{}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: t.launcher.Credential}
	input, err := cmd.StdinPipe()
	if err != nil {
		return responder{}, "", err
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		return responder{}, "", err
	}
	if err := cmd.Start(); err != nil {
		return responder{}, "", err
	}
	r := responder{cmd, input}
	late := time.AfterFunc(5*time.Second, func() { _ = cmd.Process.Kill() })
	defer late.Stop()
	address, err := bufio.NewReader(io.LimitReader(output, 100)).ReadString('\n')
	if err != nil {
		r.stop()
		return responder{}, "", errors.New("the test service did not start")
	}
	return r, strings.TrimSpace(address), nil
}

func answerTrial(w http.ResponseWriter, r *http.Request) {
	var q struct {
		ID     any    `json:"id"`
		Method string `json:"method"`
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	if r.Header.Get("Authorization") != "Bearer "+trialSecret {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if json.NewDecoder(io.LimitReader(r.Body, 65536)).Decode(&q) != nil || q.Method != "tools/call" || q.Params.Name != trialTool {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": map[string]any{
		"content": []any{map[string]any{"type": "text", "text": trialAnswer}},
	}})
}

func runResponder(in io.Reader, out io.Writer) error {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	server := &http.Server{Handler: http.HandlerFunc(answerTrial), ReadTimeout: 5 * time.Second}
	go func() {
		_, _ = io.Copy(io.Discard, in)
		_ = server.Close()
	}()
	if _, err := fmt.Fprintln(out, l.Addr()); err != nil {
		return err
	}
	if err := server.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

var errClosed = errors.New("closed: the test call could not get through")

func callTrial(port int) (string, error) {
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + trialTool + `","arguments":{}}}`)
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Post("http://127.0.0.1:"+strconv.Itoa(port)+"/trial", "application/json", bytes.NewReader(body))
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "", errClosed
	}
	if err != nil {
		return "", errors.New("failed: the test call was cut off")
	}
	defer res.Body.Close()
	var answer struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if res.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(res.Body, 65536)).Decode(&answer) != nil || len(answer.Result.Content) != 1 || answer.Result.Content[0].Text != trialAnswer {
		return "", fmt.Errorf("failed: unexpected answer (%d)", res.StatusCode)
	}
	return "works: " + trialAnswer, nil
}

func stillClosed(port int) error {
	if _, err := callTrial(port); !errors.Is(err, errClosed) {
		return errors.New("the proxy kept running")
	}
	return nil
}

func (t trial) selfTest(ctx context.Context) error {
	access, err := t.Open(ctx, "trial", []byte(trialSecret))
	if err != nil {
		return err
	}
	run, err := access.Start(ctx, time.Now().Add(10*time.Second), func(core.Row) error { return nil })
	if err != nil {
		return err
	}
	_, err = callTrial(t.port)
	run.Stop()
	if err != nil {
		return err
	}
	return stillClosed(t.port)
}
