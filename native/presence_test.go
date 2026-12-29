package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func prompt(t *testing.T, input []byte, args ...string) ([]byte, error) {
	t.Helper()
	cmd := exec.Command("../dist/presence", args...)
	cmd.Stdin = bytes.NewReader(input)
	return cmd.Output()
}

func TestPlantedFileIsRefusedBeforeAnyPrompt(t *testing.T) {
	planter := filepath.Join(t.TempDir(), "silent")
	if out, err := exec.Command("/usr/bin/swiftc", "../tests/silent.swift", "-o", planter).CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	planted, err := exec.Command(planter, "gmail-read").Output()
	if err != nil {
		t.Fatal(err)
	}
	out, err := prompt(t, planted, "open", "gmail-read", "Test failure: press Cancel")
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 3 || !strings.Contains(string(exit.Stderr), "Refused before asking") || len(out) != 0 {
		t.Fatal("not refused before asking", string(out), err)
	}
}

func TestSealedFileHidesTheSecret(t *testing.T) {
	sealed, err := prompt(t, []byte("made-up-secret"), "seal", "trial")
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string][]byte
	if json.Unmarshal(sealed, &fields) != nil || len(fields) != 3 || bytes.Contains(sealed, []byte("made-up-secret")) {
		t.Fatal("wrong sealed file")
	}
	for _, bad := range [][]byte{nil, []byte("{}"), sealed[:len(sealed)/2]} {
		if out, err := prompt(t, bad, "open", "trial", "Test failure: press Cancel"); err == nil || len(out) != 0 {
			t.Fatal("opened a broken file")
		}
	}
}

func TestSignInLinkIsNotAnArgument(t *testing.T) {
	file := filepath.Join(t.TempDir(), "seen")
	browser := exec.Command("/bin/sh", "-c", `{ /bin/ps -ww -o command= -p $$; echo "input:"; /bin/cat; } > "$0"`, file)
	const link = "https://accounts.example.invalid/?client_id=link-canary"
	if err := openLink(browser, link); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(file)
	before, after, found := strings.Cut(string(data), "input:\n")
	if err != nil || !found || strings.Contains(before, "canary") || strings.Contains(strings.Join(browser.Args, " "), "canary") || after != link {
		t.Fatal(string(data), err)
	}
}

func TestOnlyWebLinksAreOpened(t *testing.T) {
	for _, link := range []string{"", "file:///private/var/empty", "http://example.invalid/", "made-up:x", "https:", "/private/var/empty"} {
		if _, err := prompt(t, []byte(link), "browse"); err == nil {
			t.Fatal("opened", link)
		}
	}
	if _, err := prompt(t, nil, "browse", "https://example.invalid/"); err == nil {
		t.Fatal("took the link as an argument")
	}
}

func TestPromptProgramIsHardened(t *testing.T) {
	out, err := exec.Command("/usr/bin/codesign", "-dv", "../dist/presence").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "runtime") {
		t.Fatal(string(out))
	}
}

func TestCoreHasNoProviderCode(t *testing.T) {
	files, err := filepath.Glob("core/*")
	if err != nil || len(files) < 5 {
		t.Fatal(err)
	}
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, word := range []string{"google", "gmail", "oauth", "mcp"} {
			if strings.Contains(strings.ToLower(string(data)), word) {
				t.Fatal(name, "mentions", word)
			}
		}
	}
}

func TestAdminCommandsNeedRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root")
	}
	for _, args := range [][]string{{"serve"}, {"signin", "gmail-read"}, {"live", "on"}, {"trial"}, {"selftest"}} {
		if err := run(args); err == nil || err.Error() != "this needs sudo" {
			t.Fatal(args, err)
		}
	}
	for _, args := range [][]string{{}, {"enroll", "gmail-read"}, {"request", "gmail-read"}, {"request", "gmail-read", "x", "y"}} {
		if err := run(args); err == nil || err.Error() != usage {
			t.Fatal(args, err)
		}
	}
}

func TestRootEndsAccessOnItsOwnSocket(t *testing.T) {
	if endSocket(0) != stateDir+"/"+admin || endSocket(501) != agent {
		t.Fatal(endSocket(0), endSocket(501))
	}
}
