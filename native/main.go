package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"time"

	"approval/core"
	"approval/google"
	"approval/mcpproxy"
)

const (
	programs = "/Library/ApprovalService/"
	stateDir = "/private/var/db/approval-service"
	sockets  = "/private/var/run/approval-service"
	agent    = sockets + "/agent.sock"
	admin    = "admin.sock"
	account  = "_approvalproxy"
)

const (
	adminMode = 0o600
	agentMode = 0o666
)

const usage = `Usage:
  approval request LEVEL 'reason' [minutes]
  approval status | end | revoke LEVEL
  approval call
With sudo:
  approval end
  approval signin LEVEL [--change-client]
  approval trial
  approval live on|off`

func launcher() (mcpproxy.Launcher, error) {
	u, err := user.Lookup(account)
	if err != nil {
		return mcpproxy.Launcher{}, err
	}
	uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
	if err := errors.Join(err1, err2); err != nil || uid == 0 || gid == 0 {
		return mcpproxy.Launcher{}, errors.New("the proxy account is wrong")
	}
	return mcpproxy.Launcher{Program: programs + "approval-proxy", Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}, nil
}

func serve() error {
	syscall.Umask(0o077)
	store, err := core.OpenStore(stateDir, 0)
	if err != nil {
		return err
	}
	settings, err := store.Settings()
	if err != nil {
		return err
	}
	l, err := launcher()
	if err != nil {
		return err
	}
	b := core.NewBroker(store, core.MacPrompter{Program: programs + "presence", UID: settings.UID}, func() core.State { return core.ReadSession(settings.UID) }, newTrial(l, programs+"approval"), google.New(l))
	if err := os.Mkdir(sockets, 0o755); err != nil && !os.IsExist(err) {
		return err
	}
	info, err := os.Lstat(sockets)
	if err != nil {
		return err
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || !info.IsDir() || stat.Uid != 0 {
		return errors.New("the socket folder is not trusted")
	}
	if err := errors.Join(os.Lchown(sockets, 0, 0), os.Chmod(sockets, 0o755)); err != nil {
		return err
	}
	adminSocket, err := core.Listen(store.Path(admin), adminMode)
	if err != nil {
		return err
	}
	agentSocket, err := core.Listen(agent, agentMode)
	if err != nil {
		return err
	}
	return host(store, b, settings.UID, adminSocket, agentSocket)
}

func host(store *core.Store, b *core.Broker, uid int, adminSocket, agentSocket net.Listener) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer stop()
	go b.Watch(ctx)
	go b.Serve(adminSocket, []int{0}, core.AdminVerbs)
	go b.Serve(agentSocket, []int{uid, 0}, core.AgentVerbs)
	if err := store.Record("service started", "", nil); err != nil {
		return err
	}
	<-ctx.Done()
	b.Stop()
	return errors.Join(agentSocket.Close(), adminSocket.Close())
}

func ask(label string, hidden bool) (string, error) {
	fmt.Print(label)
	if hidden {
		echo := func(mode string) error {
			c := exec.Command("/bin/stty", mode)
			c.Stdin = os.Stdin
			return c.Run()
		}
		if err := echo("-echo"); err != nil {
			return "", errors.New("run this in Terminal")
		}
		defer func() { _ = echo("echo"); fmt.Println() }()
	}
	text, err := input.ReadString('\n')
	if text = strings.TrimSpace(text); err != nil || text == "" {
		return "", errors.New("nothing was entered")
	}
	return text, nil
}

var input = bufio.NewReader(os.Stdin)

func client(store *core.Store, change bool) (google.Client, error) {
	var c google.Client
	data, err := store.Read("google-client.json")
	if err == nil && !change {
		return c, core.Decode(data, &c)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return c, err
	}
	if c.Account, err = ask("Google account email: ", false); err != nil {
		return c, err
	}
	if c.ID, err = ask("Desktop client ID: ", false); err != nil {
		return c, err
	}
	if c.Secret, err = ask("Desktop client secret (hidden): ", true); err != nil {
		return c, err
	}
	data, err = json.Marshal(c)
	if err != nil {
		return c, err
	}
	return c, store.Write("google-client.json", data)
}

func openLink(browser *exec.Cmd, link string) error {
	browser.Stdin = strings.NewReader(link)
	return browser.Run()
}

func signin(level string, change bool) error {
	store, err := core.OpenStore(stateDir, 0)
	if err != nil {
		return err
	}
	settings, err := store.Settings()
	if err != nil {
		return err
	}
	if !settings.Live {
		return errors.New("live use is off until the review is finished")
	}
	c, err := client(store, change)
	if err != nil {
		return err
	}
	fmt.Printf("Your browser will open. Sign in as %s and allow %s.\n", c.Account, core.Title(level))
	stop, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	ctx, done := context.WithTimeout(stop, 5*time.Minute)
	defer done()
	secret, err := google.New(mcpproxy.Launcher{}).SignIn(ctx, level, c, func(link string) error {
		cmd, err := core.InSession(ctx, settings.UID, programs+"presence", "browse")
		if err != nil {
			return err
		}
		return openLink(cmd, link)
	})
	if err != nil {
		return err
	}
	return send(store.Path(admin), core.Message{Verb: "enroll", Level: level, Secret: secret}, core.Title(level)+" is set up.")
}

func send(path string, m core.Message, done string) error {
	r, err := core.Send(path, m)
	if err != nil {
		return err
	}
	if !r.OK {
		return errors.New(r.Text)
	}
	if done == "" {
		done = r.Text
	}
	fmt.Println(done)
	return nil
}

func endSocket(uid int) string {
	if uid == 0 {
		return stateDir + "/" + admin
	}
	return agent
}

func run(args []string) error {
	verb, rest := "", []string{}
	if len(args) > 0 {
		verb, rest = args[0], args[1:]
	}
	private := map[string]bool{"serve": true, "selftest": true, "signin": true, "trial": true, "live": true}
	if private[verb] && os.Geteuid() != 0 {
		return errors.New("this needs sudo")
	}
	adminPath := stateDir + "/" + admin
	switch {
	case verb == "serve" && len(rest) == 0:
		return serve()
	case verb == "selftest" && len(rest) == 0:
		l, err := launcher()
		if err != nil {
			return err
		}
		return newTrial(l, programs+"approval").selfTest(context.Background())
	case verb == "signin" && (len(rest) == 1 || len(rest) == 2 && rest[1] == "--change-client"):
		return signin(rest[0], len(rest) == 2)
	case verb == "trial" && len(rest) == 0:
		return send(adminPath, core.Message{Verb: "enroll", Level: "trial", Secret: []byte(trialSecret)}, "A made-up secret is ready. Now run: "+programs+"approval request trial 'testing' 5")
	case verb == "live" && len(rest) == 1 && (rest[0] == "on" || rest[0] == "off"):
		return send(adminPath, core.Message{Verb: "live", On: rest[0] == "on"}, "Live use is "+rest[0]+".")
	case verb == "responder" && len(rest) == 0:
		return runResponder(os.Stdin, os.Stdout)
	case verb == "call" && len(rest) == 0:
		text, err := callTrial(trialPort)
		if err == nil {
			fmt.Println(text)
		}
		return err
	case verb == "status" && len(rest) == 0:
		return send(agent, core.Message{Verb: verb}, "")
	case verb == "end" && len(rest) == 0:
		return send(endSocket(os.Geteuid()), core.Message{Verb: verb}, "")
	case verb == "revoke" && len(rest) == 1:
		return send(agent, core.Message{Verb: verb, Level: rest[0]}, "")
	case verb == "request" && (len(rest) == 2 || len(rest) == 3):
		m := core.Message{Verb: verb, Level: rest[0], Reason: rest[1]}
		if len(rest) == 3 {
			n, err := strconv.Atoi(rest[2])
			if err != nil {
				return errors.New(usage)
			}
			m.Minutes = &n
		}
		return send(agent, m, "")
	}
	return errors.New(usage)
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
