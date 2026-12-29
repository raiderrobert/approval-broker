package core

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"time"

	"golang.org/x/sys/unix"
)

type Message struct {
	Verb    string `json:"verb"`
	Level   string `json:"level,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Minutes *int   `json:"minutes,omitempty"`
	Secret  []byte `json:"secret,omitempty"`
	On      bool   `json:"on,omitempty"`
}

type Reply struct {
	OK   bool   `json:"ok"`
	Text string `json:"text"`
}

var AgentVerbs = []string{"request", "status", "end", "revoke"}
var AdminVerbs = []string{"enroll", "live", "end"}

const firstMessageWait = 500 * time.Millisecond

func peer(c net.Conn) (int, error) {
	u, ok := c.(*net.UnixConn)
	if !ok {
		return 0, errors.New("not a local socket")
	}
	raw, err := u.SyscallConn()
	if err != nil {
		return 0, err
	}
	uid := -1
	var inner error
	err = raw.Control(func(fd uintptr) {
		cred, e := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if e != nil {
			inner = e
			return
		}
		uid = int(cred.Uid)
	})
	return uid, errors.Join(err, inner)
}

func Listen(path string, owner int) (net.Listener, error) {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := errors.Join(os.Chmod(path, 0o600), os.Lchown(path, owner, -1)); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func (b *Broker) Serve(l net.Listener, users []int, verbs []string) {
	slots := make(chan struct{}, 16)
	for {
		c, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		slots <- struct{}{}
		go func() {
			defer func() { <-slots }()
			defer c.Close()
			b.handle(c, users, verbs)
		}()
	}
}

func (b *Broker) handle(c net.Conn, users []int, verbs []string) {
	uid, err := peer(c)
	if err != nil || !slices.Contains(users, uid) {
		return
	}
	_ = c.SetDeadline(time.Now().Add(firstMessageWait))
	line, err := bufio.NewReader(io.LimitReader(c, 32768)).ReadBytes('\n')
	if err != nil {
		return
	}
	var m Message
	reply := Reply{Text: "refused"}
	if Decode(line, &m) == nil && slices.Contains(verbs, m.Verb) {
		reply = b.answer(m)
	} else {
		_ = b.repeats.record("refused", "", Row{"why": "invalid message"})
	}
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_ = json.NewEncoder(c).Encode(reply)
}

func (b *Broker) answer(m Message) Reply {
	var err error
	text := "done"
	switch m.Verb {
	case "status":
		text = b.Status()
	case "end":
		b.End("ended by request")
		text = "closed"
	case "request":
		if err = b.Request(m.Level, m.Reason, m.Minutes); err == nil {
			text = b.Status()
		}
	case "revoke":
		err = b.Revoke(m.Level)
		text = "revoked"
	case "enroll":
		err = b.Enroll(context.Background(), m.Level, m.Secret)
	case "live":
		err = b.SetLive(m.On)
	}
	if err != nil {
		return Reply{Text: "refused: " + err.Error()}
	}
	return Reply{OK: true, Text: text}
}

func Send(path string, m Message) (Reply, error) {
	var r Reply
	c, err := net.DialTimeout("unix", path, 3*time.Second)
	if err != nil {
		return r, errors.New("the approval service is not running")
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Minute))
	if err := json.NewEncoder(c).Encode(m); err != nil {
		return r, err
	}
	return r, json.NewDecoder(io.LimitReader(c, 4096)).Decode(&r)
}
