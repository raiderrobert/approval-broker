package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const fakeTools = `#!/bin/sh
tool=${0##*/}
echo "$tool $*" >> "$FAKE/calls"
broken() { test -e "$FAKE/broken-$1"; }
listing() {
    broken "empty$1" && exit 0
    if [ -n "$2" ]; then echo "daemon 1"; echo "_other $2"; else echo daemon; echo _other; fi
    for record in "$FAKE/records$1"/*; do
        [ -d "$record" ] && echo "${record##*/} $([ -z "$2" ] || cat "$record"/*ID)" | sed 's/ $//'
    done
    broken "list$1" && exit 69
    exit 0
}
case "$tool $*" in
"id -u") echo 0 ;;
"stat "*) echo 501 ;;
"dscl . -list /Users UniqueID") listing /Users 499 ;;
"dscl . -list /Groups PrimaryGroupID") listing /Groups 498 ;;
"dscl . -list "*) listing "$3" "" ;;
"dscl . -create "*) if broken create; then exit 1; fi; mkdir -p "$FAKE/records$3"; [ -z "$4" ] || echo "$5" > "$FAKE/records$3/$4" ;;
"dscl . -delete "*)
    if broken delete; then exit 1; fi
    rm -r "$FAKE/records$3"
    if broken after-delete; then touch "$FAKE/broken-list/Users" "$FAKE/broken-list/Groups"; fi ;;
"launchctl bootstrap "*) touch "$FAKE/running"; mkdir "$FAKE/private/var/run/approval-service"; touch "$FAKE/private/var/run/approval-service/agent.sock" ;;
"launchctl bootout "*) rm "$FAKE/running" ;;
"launchctl print "*) if broken launchctl; then exit 1; fi; test -e "$FAKE/running" || exit 113 ;;
esac
`

const unpacked = "private/var/root/approval-get/source"

const fakeCompile = `#!/bin/sh
set -eu
echo "compile $*" >> "$FAKE/calls"
test ! -e "$FAKE/broken-compile"
mkdir -p "$2" "$3"
cp "$FAKE"/dist/* "$3"
`

type sandbox struct {
	t    *testing.T
	root string
}

func newSandbox(t *testing.T, service string) *sandbox {
	t.Helper()
	s := &sandbox{t, t.TempDir()}
	for _, dir := range []string{"Library/LaunchDaemons", "private/var/db", "private/var/run", unpacked, "dist", "bin", "broken-list", "broken-empty"} {
		if err := os.MkdirAll(s.path(dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"id", "stat", "dscl", "launchctl", "chown"} {
		s.write("bin/"+name, fakeTools)
	}
	for name, text := range map[string]string{"approval": service, "approval-proxy": "proxy", "presence": "presence"} {
		s.write("dist/"+name, text)
	}
	s.write(unpacked+"/uninstall", s.adapt("../uninstall"))
	s.write(unpacked+"/install", s.adapt("../install"))
	s.write(unpacked+"/compile", fakeCompile)
	return s
}

func (s *sandbox) path(name string) string { return filepath.Join(s.root, name) }

func (s *sandbox) write(name, text string) {
	s.t.Helper()
	if err := os.WriteFile(s.path(name), []byte(text), 0o755); err != nil {
		s.t.Fatal(err)
	}
}

func (s *sandbox) adapt(name string) string {
	s.t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		s.t.Fatal(err)
	}
	return strings.NewReplacer(
		"=/Library/", "="+s.root+"/Library/",
		"=/private/", "="+s.root+"/private/",
		"PATH=/usr/bin", "PATH="+s.root+"/bin:/usr/bin",
	).Replace(string(data))
}

func (s *sandbox) run(input string, args ...string) (string, error) {
	cmd := exec.Command("/bin/sh", args...)
	cmd.Env = []string{"FAKE=" + s.root, "SUDO_UID=501"}
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (s *sandbox) clean() {
	s.t.Helper()
	for _, pattern := range []string{"Library/ApprovalService", "Library/LaunchDaemons/*", "private/var/db/*", "private/var/run/*", "private/var/root/approval-install*", "records/*/*", "running"} {
		if found, _ := filepath.Glob(s.path(pattern)); len(found) != 0 {
			s.t.Fatal("left behind", found)
		}
	}
}

func TestInstallThenUninstall(t *testing.T) {
	s := newSandbox(t, "#!/bin/sh\nexit 0\n")
	if out, err := s.run("", s.path(unpacked+"/install")); err != nil {
		t.Fatal(out)
	}
	modes := map[string]os.FileMode{"Library/ApprovalService": 0o755, "Library/ApprovalService/presence": 0o755, "Library/LaunchDaemons/local.approval-service.plist": 0o644, "private/var/db/approval-service": 0o700, "private/var/db/approval-service/settings.json": 0o600}
	for name, mode := range modes {
		info, err := os.Stat(s.path(name))
		if err != nil || info.Mode().Perm() != mode {
			t.Fatal(name, info, err)
		}
	}
	if out, err := exec.Command("/usr/bin/plutil", "-lint", s.path("Library/LaunchDaemons/local.approval-service.plist")).CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	settings, _ := os.ReadFile(s.path("private/var/db/approval-service/settings.json"))
	if !strings.Contains(string(settings), `"live": false`) || !strings.Contains(string(settings), `"uid": 501`) {
		t.Fatal(string(settings))
	}
	if id, _ := os.ReadFile(s.path("records/Users/_approvalproxy/UniqueID")); string(id) != "497\n" {
		t.Fatal("wrong account number", string(id))
	}
	if out, err := s.run("", s.path(unpacked+"/install")); err == nil || !strings.Contains(out, "already exists") {
		t.Fatal(out)
	}
	s.write("private/var/db/approval-service/sealed-trial", "sealed")
	installed := s.path("Library/ApprovalService/uninstall")
	for _, answer := range []string{"", "no\n"} {
		if out, err := s.run(answer, installed); err == nil || !strings.Contains(out, "every saved sign-in") || !strings.Contains(out, "Nothing was removed") {
			t.Fatal(out)
		}
	}
	if _, err := os.Stat(s.path("private/var/db/approval-service/sealed-trial")); err != nil {
		t.Fatal("removed without a yes")
	}
	if out, err := s.run("remove\n", installed); err != nil || !strings.Contains(out, "Removed.") {
		t.Fatal(out)
	}
	s.clean()
}

func (s *sandbox) has(name string) bool {
	_, err := os.Lstat(s.path(name))
	return err == nil
}

func (s *sandbox) called(text string) bool {
	calls, _ := os.ReadFile(s.path("calls"))
	return strings.Contains(string(calls), text)
}

func (s *sandbox) install() {
	s.t.Helper()
	if out, err := s.run("", s.path(unpacked+"/install")); err != nil {
		s.t.Fatal(out)
	}
}

const working = "#!/bin/sh\nexit 0\n"

func TestInstallerBuildsInsideTheRootFolder(t *testing.T) {
	s := newSandbox(t, working)
	s.install()
	calls, _ := os.ReadFile(s.path("calls"))
	for _, line := range strings.Split(string(calls), "\n") {
		args := strings.Fields(line)
		if len(args) == 0 || args[0] != "compile" {
			continue
		}
		if len(args) != 4 || args[1] != s.path(unpacked) || !strings.HasPrefix(args[2], s.path("private/var/root/approval-install.")) || !strings.HasPrefix(args[3], s.path("private/var/root/approval-install.")) {
			t.Fatal(line)
		}
		return
	}
	t.Fatal("nothing was built")
}

func TestInstallerRefusesAFolderOthersCanChange(t *testing.T) {
	s := newSandbox(t, working)
	for _, name := range []string{"install", "compile", "uninstall"} {
		data, err := os.ReadFile(s.path(unpacked + "/" + name))
		if err != nil {
			t.Fatal(err)
		}
		s.write("dist/"+name, string(data))
	}
	if out, err := s.run("", s.path("dist/install")); err == nil || !strings.Contains(out, "nothing was installed") {
		t.Fatal(out)
	}
	s.clean()
	if s.called("compile") {
		t.Fatal("built from a folder that others can change")
	}
}

func TestInstallerStopsWhenTheBuildFails(t *testing.T) {
	s := newSandbox(t, working)
	s.write("broken-compile", "")
	if out, err := s.run("", s.path(unpacked+"/install")); err == nil || !strings.Contains(out, "Nothing was installed.") {
		t.Fatal(out)
	}
	s.clean()
	s = newSandbox(t, working)
	s.write(unpacked+"/compile", fakeCompile+"touch \"$FAKE/running\"\n")
	if out, err := s.run("", s.path(unpacked+"/install")); err == nil || !strings.Contains(out, "already exists. Nothing was installed.") {
		t.Fatal("missed a service that appeared during the build", out)
	}
	if s.has("Library/ApprovalService") || s.called("dscl . -create") {
		t.Fatal("changed something")
	}
}

func TestFailedInstallCleansUp(t *testing.T) {
	for name, service := range map[string]string{
		"self-test fails":        "#!/bin/sh\nexit 1\n",
		"service does not start": "#!/bin/sh\n[ \"$1\" = selftest ]\n",
	} {
		t.Run(name, func(t *testing.T) {
			s := newSandbox(t, service)
			if out, err := s.run("", s.path(unpacked+"/install")); err == nil || !strings.Contains(out, "Removing only what it added") {
				t.Fatal(out)
			}
			s.clean()
		})
	}
}

func TestRollbackKeepsWhatItDidNotCreate(t *testing.T) {
	s := newSandbox(t, "#!/bin/sh\nmkdir \"$FAKE/private/var/run/approval-service\"\ntouch \"$FAKE/private/var/run/approval-service/other\" \"$FAKE/running\"\nexit 1\n")
	if out, err := s.run("", s.path(unpacked+"/install")); err == nil || !strings.Contains(out, "Removing only what it added") {
		t.Fatal(out)
	}
	if !s.has("private/var/run/approval-service/other") || !s.has("running") || s.called("launchctl bootout") {
		t.Fatal("rollback touched something it did not create")
	}
	if s.has("Library/ApprovalService") || s.has("private/var/db/approval-service") || s.has("records/Users/_approvalproxy") {
		t.Fatal("rollback left something it created")
	}
}

func TestInstallerRefusesExistingPieces(t *testing.T) {
	for name, make := range map[string]func(*sandbox){
		"runtime folder": func(s *sandbox) {
			_ = os.Mkdir(s.path("private/var/run/approval-service"), 0o755)
			s.write("private/var/run/approval-service/other", "")
		},
		"service": func(s *sandbox) { s.write("running", "") },
		"user":    func(s *sandbox) { _ = os.MkdirAll(s.path("records/Users/_approvalproxy"), 0o755) },
		"group":   func(s *sandbox) { _ = os.MkdirAll(s.path("records/Groups/_approvalproxy"), 0o755) },
	} {
		t.Run(name, func(t *testing.T) {
			s := newSandbox(t, working)
			make(s)
			out, err := s.run("", s.path(unpacked+"/install"))
			if err == nil || !strings.Contains(out, "already exists. Nothing was installed.") {
				t.Fatal(out)
			}
			if s.has("Library/ApprovalService") || s.called("dscl . -create") || s.called("dscl . -delete") || s.called("launchctl boot") {
				t.Fatal("changed something")
			}
			if name == "runtime folder" && !s.has("private/var/run/approval-service/other") {
				t.Fatal("deleted an existing file")
			}
		})
	}
}

func TestInstallerStopsWhenLookupsFail(t *testing.T) {
	for _, broken := range []string{"broken-list/Users", "broken-list/Groups", "broken-empty/Users", "broken-empty/Groups", "broken-launchctl"} {
		t.Run(broken, func(t *testing.T) {
			s := newSandbox(t, working)
			s.write(broken, "")
			if out, err := s.run("", s.path(unpacked+"/install")); err == nil || !strings.Contains(out, "Nothing was installed.") {
				t.Fatal(out)
			}
			s.clean()
			if s.called("dscl . -create") || s.called("launchctl boot") {
				t.Fatal("went on after a failed lookup")
			}
		})
	}
	s := newSandbox(t, working)
	s.write("broken-create", "")
	if out, err := s.run("", s.path(unpacked+"/install")); err == nil {
		t.Fatal(out)
	}
	s.clean()
}

func TestUninstallerReportsFailedLookups(t *testing.T) {
	uninstall := "Library/ApprovalService/uninstall"
	for _, broken := range []string{"broken-list/Users", "broken-list/Groups", "broken-empty/Users"} {
		s := newSandbox(t, working)
		s.install()
		s.write(broken, "")
		out, err := s.run("remove\n", s.path(uninstall))
		if err == nil || !strings.Contains(out, "Nothing was removed") || !s.has("private/var/db/approval-service/settings.json") || !s.has("running") {
			t.Fatal(broken, out)
		}
	}
	for broken, message := range map[string]string{"broken-after-delete": "could not look up", "broken-delete": "Still there: /Users/_approvalproxy"} {
		s := newSandbox(t, working)
		s.install()
		s.write(broken, "")
		out, err := s.run("remove\n", s.path(uninstall))
		if err == nil || !strings.Contains(out, message) || strings.Contains(out, "Removed.") || !s.has(uninstall) {
			t.Fatal(broken, out)
		}
	}
}

func TestUninstallKeepsUnknownRuntimeFiles(t *testing.T) {
	s := newSandbox(t, working)
	s.install()
	s.write("private/var/run/approval-service/other", "")
	out, err := s.run("remove\n", s.path("Library/ApprovalService/uninstall"))
	if err == nil || strings.Contains(out, "Removed.") || !s.has("private/var/run/approval-service/other") || s.has("private/var/run/approval-service/agent.sock") {
		t.Fatal(out)
	}
}
