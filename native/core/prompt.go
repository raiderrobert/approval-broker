package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
)

type Prompter interface {
	Open(ctx context.Context, level, text string, sealedKey []byte) ([]byte, error)
	Seal(ctx context.Context, level string, key []byte) ([]byte, error)
}

type MacPrompter struct {
	Program string
	UID     int
}

func InSession(ctx context.Context, uid int, args ...string) (*exec.Cmd, error) {
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return nil, err
	}
	base := []string{"asuser", u.Uid, "/usr/bin/sudo", "-n", "-u", "#" + u.Uid, "/usr/bin/env", "-i", "HOME=" + u.HomeDir, "PATH=/usr/bin:/bin"}
	cmd := exec.CommandContext(ctx, "/bin/launchctl", append(base, args...)...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second
	return cmd, nil
}

func (m MacPrompter) run(ctx context.Context, input []byte, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	cmd, err := InSession(ctx, m.UID, append([]string{m.Program}, args...)...)
	if err != nil {
		return nil, err
	}
	cmd.Stdin = bytes.NewReader(input)
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, errors.New("nothing returned")
	}
	return out, nil
}

func (m MacPrompter) Open(ctx context.Context, level, text string, sealedKey []byte) ([]byte, error) {
	return m.run(ctx, sealedKey, "open", level, text)
}

func (m MacPrompter) Seal(ctx context.Context, level string, key []byte) ([]byte, error) {
	return m.run(ctx, key, "seal", level)
}

var plainLetters = []*unicode.RangeTable{unicode.Latin, unicode.Greek, unicode.Cyrillic, unicode.Han, unicode.Hiragana, unicode.Katakana}

func plain(r rune) bool {
	switch {
	case r > ' ' && r <= '~':
		return true
	case r >= '\uac00' && r <= '\ud7a3':
		return true
	case unicode.IsLetter(r) && r <= '\uffff':
		return unicode.In(r, plainLetters...)
	}
	return strings.ContainsRune("\u2013\u2014\u2018\u2019\u201c\u201d\u2026\u3001\u3002", r)
}

func Clean(reason string) string {
	text := strings.Map(func(r rune) rune {
		switch {
		case unicode.In(r, unicode.M):
			return -1
		case unicode.In(r, unicode.C, unicode.Z):
			return ' '
		case plain(r):
			return r
		}
		return '?'
	}, reason)
	runes := []rune(strings.Join(strings.Fields(text), " "))
	return string(runes[:min(len(runes), 100)])
}

func Title(level string) string {
	text := strings.ReplaceAll(level, "-", " ")
	return strings.ToUpper(text[:1]) + text[1:]
}

func requestText(level string, minutes int, reason string) string {
	return fmt.Sprintf("%s for %d min maximum. Untrusted agent reason: %s", Title(level), minutes, reason)
}
