package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const fakeGo = `#!/bin/sh
{ echo "go $*"; /usr/bin/env; } >> "%s"
while [ $# -gt 0 ]; do
    if [ "$1" = -o ]; then /bin/cp /usr/bin/true "$2"; fi
    shift
done
`

func save(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o700); err != nil {
		t.Fatal(err)
	}
}

func pack(t *testing.T, archive, folder, name string) string {
	t.Helper()
	if out, err := exec.Command("/usr/bin/tar", "-czf", archive, "-C", folder, name).CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	data, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("${1}%x", sha256.Sum256(data))
}

type buildRig struct {
	t                                  *testing.T
	root, source, cache, out, log, bad string
}

func newBuild(t *testing.T) *buildRig {
	t.Helper()
	root := t.TempDir()
	b := &buildRig{t, root, root + "/source", root + "/cache", root + "/out", root + "/log", root + "/poison"}
	save(t, root+"/parts/go/bin/go", fmt.Sprintf(fakeGo, b.log))
	save(t, root+"/parts/iron/file", "before\n")
	save(t, b.source+"/iron.patch", "--- a/file\n+++ b/file\n@@ -1 +1 @@\n-before\n+after\n")
	save(t, b.source+"/Presence.swift", "print(1)\n")
	save(t, b.source+"/native/go.mod", "")
	save(t, b.cache+"/empty", "")
	goHash := pack(t, b.cache+"/go.tgz", root+"/parts", "go")
	ironHash := pack(t, b.cache+"/iron-proxy.tgz", root+"/parts", "iron")
	data, err := os.ReadFile("../compile")
	if err != nil {
		t.Fatal(err)
	}
	script := regexp.MustCompile(`(?m)^(go_\w+=)\w+$`).ReplaceAllString(string(data), goHash)
	script = regexp.MustCompile(`(?m)^(iron=)\w+$`).ReplaceAllString(script, ironHash)
	save(t, b.source+"/compile", script)
	trap := "#!/bin/sh\necho \"poison ${0##*/}\" >> \"" + b.log + "\"\nexit 1\n"
	for _, name := range []string{"go", "clang", "cc", "swiftc", "curl", "patch", "tar", "shasum", "find", "codesign", "xcrun", "git"} {
		save(t, b.bad+"/"+name, trap)
	}
	save(t, b.bad+"/Library/Application Support/go/env", "GOFLAGS=-toolexec="+b.bad+"/go\n")
	return b
}

func (b *buildRig) run() (string, error) {
	cmd := exec.Command("/bin/sh", b.source+"/compile", b.source, b.cache, b.out)
	cmd.Env = []string{"PATH=" + b.bad + ":/usr/bin:/bin"}
	for _, name := range []string{"HOME", "CC", "CXX", "GOENV", "GOROOT", "GOPATH", "GOCACHE", "GOMODCACHE", "GOPROXY", "GOFLAGS", "GOTOOLCHAIN", "GOWORK", "GONOSUMDB", "GOINSECURE", "CGO_CFLAGS", "CGO_LDFLAGS", "CPATH", "LIBRARY_PATH", "SDKROOT", "DEVELOPER_DIR", "TOOLCHAINS", "PERL5LIB", "ENV", "BASH_ENV", "CURL_HOME", "TMPDIR"} {
		cmd.Env = append(cmd.Env, name+"="+b.bad)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (b *buildRig) seen() string {
	data, _ := os.ReadFile(b.log)
	return string(data)
}

func TestBuildUsesNothingFromTheAccount(t *testing.T) {
	b := newBuild(t)
	if out, err := b.run(); err != nil {
		t.Fatal(out)
	}
	log := b.seen()
	if strings.Contains(log, "poison") || strings.Count(log, "go build ") != 2 {
		t.Fatal(log)
	}
	for _, want := range []string{"GOENV=off", "GOWORK=off", "GOTOOLCHAIN=local", "GOPROXY=https://proxy.golang.org", "GOFLAGS=-mod=readonly -modcacherw", "HOME=" + b.cache + "/home", "GOPATH=" + b.cache + "/gopath", "GOMODCACHE=" + b.cache + "/modules", "GOCACHE=" + b.cache + "/objects", "TMPDIR=" + b.cache + "/tmp", "CC=/Library/Developer/CommandLineTools/usr/bin/clang", "SDKROOT=/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk", "PATH=" + b.cache + "/go/bin:/usr/bin:/bin:/usr/sbin:/sbin"} {
		if strings.Count(log, "\n"+want+"\n") != 2 {
			t.Error("missing", want)
		}
	}
	if data, _ := os.ReadFile(b.cache + "/iron-proxy/file"); string(data) != "after\n" {
		t.Error("the patch was not applied", string(data))
	}
	for _, name := range []string{"approval", "approval-proxy", "presence"} {
		if out, err := exec.Command("/usr/bin/codesign", "-dv", b.out+"/"+name).CombinedOutput(); err != nil || !strings.Contains(string(out), "runtime") {
			t.Error(name, string(out))
		}
	}
}

func TestBuildRefusesChangedDownloads(t *testing.T) {
	for _, name := range []string{"go.tgz", "iron-proxy.tgz"} {
		b := newBuild(t)
		save(t, b.cache+"/"+name, "changed")
		if out, err := b.run(); err == nil || !strings.Contains(out, name+" does not match") {
			t.Fatal(out)
		}
		if _, err := os.Stat(b.cache + "/" + name); err == nil || b.seen() != "" {
			t.Fatal("used a changed download", b.seen())
		}
	}
}

func TestBuildRefusesToolsOthersCanChange(t *testing.T) {
	b := newBuild(t)
	data, err := os.ReadFile(b.source + "/compile")
	if err != nil {
		t.Fatal(err)
	}
	save(t, b.root+"/tools/usr/bin/swiftc", "#!/bin/sh\n")
	save(t, b.source+"/compile", strings.Replace(string(data), "tools=/Library/Developer/CommandLineTools", "tools="+b.root+"/tools", 1))
	if out, err := b.run(); err == nil || !strings.Contains(out, "Programs other than root can change") || b.seen() != "" {
		t.Fatal(out, b.seen())
	}
}
