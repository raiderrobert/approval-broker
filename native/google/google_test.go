package google

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"approval/core"
	"approval/mcpproxy"
)

type fake struct {
	*httptest.Server
	code      int
	scope     string
	account   string
	audience  string
	refresh   string
	error     string
	challenge string
	forms     []url.Values
	paths     []string
}

func newFake(t *testing.T) (*fake, *Provider) {
	t.Helper()
	f := &fake{code: 200, scope: strings.Join(scopes("gmail-read"), " "), account: "person@example.com", audience: "fake-client", refresh: "fake-refresh-token"}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.forms = append(f.forms, r.PostForm)
		f.paths = append(f.paths, r.URL.Path)
		if f.error != "" {
			w.WriteHeader(400)
			fmt.Fprintf(w, `{"error":%q}`, f.error)
			return
		}
		if r.PostForm.Get("grant_type") == "authorization_code" {
			sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
			if f.challenge == "" || base64.RawURLEncoding.EncodeToString(sum[:]) != f.challenge || r.PostForm.Get("code") != "good-code" {
				w.WriteHeader(400)
				return
			}
		}
		claims, _ := json.Marshal(map[string]any{"aud": f.audience, "email": f.account, "email_verified": true})
		w.Header().Set("Location", "/elsewhere")
		w.WriteHeader(f.code)
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "fake-access-token", "refresh_token": f.refresh, "token_type": "Bearer", "scope": f.scope, "expires_in": 99, "id_token": "e30." + base64.RawURLEncoding.EncodeToString(claims) + ".sig"})
	}))
	t.Cleanup(f.Close)
	p := New(mcpproxy.Launcher{})
	p.oauth = f.URL
	return f, p
}

var testClient = Client{ID: "fake-client", Secret: "fake-secret", Account: "Person@example.com"}

func signIn(t *testing.T, f *fake, p *Provider, visit func(redirect, state string)) ([]byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return p.SignIn(ctx, "gmail-read", testClient, func(link string) error {
		u, err := url.Parse(link)
		if err != nil {
			return err
		}
		q := u.Query()
		f.challenge = q.Get("code_challenge")
		if u.Host != "accounts.google.com" || q.Get("code_challenge_method") != "S256" || q.Get("access_type") != "offline" || q.Get("scope") != strings.Join(scopes("gmail-read"), " ") || strings.Contains(link, "fake-secret") {
			t.Error("wrong link", link)
		}
		host := strings.TrimPrefix(q.Get("redirect_uri"), "http://")
		if h, _, err := net.SplitHostPort(host); err != nil || h != "127.0.0.1" {
			t.Error("wrong redirect", host)
		}
		go visit(q.Get("redirect_uri"), q.Get("state"))
		return nil
	})
}

func get(link string) int {
	res, err := http.Get(link)
	if err != nil {
		return 0
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, res.Body)
	return res.StatusCode
}

func TestSignIn(t *testing.T) {
	f, p := newFake(t)
	secret, err := signIn(t, f, p, func(redirect, state string) {
		for _, bad := range []string{"/?code=evil&state=wrong", "/?code=evil", "/other?code=evil&state=" + state} {
			if get(redirect+bad) != 400 {
				t.Error("accepted", bad)
			}
		}
		get(redirect + "/?code=good-code&state=" + state)
	})
	if err != nil {
		t.Fatal(err)
	}
	var c Credential
	if core.Decode(secret, &c) != nil || c.Refresh != "fake-refresh-token" || c.ID != "fake-client" || c.Secret != "fake-secret" {
		t.Fatal("wrong credential")
	}
	if p.Check("gmail-read", secret) != nil {
		t.Fatal("service would refuse it")
	}
}

func TestSignInRefusals(t *testing.T) {
	for name, change := range map[string]func(*fake){
		"another account":  func(f *fake) { f.account = "attacker@example.com" },
		"another app":      func(f *fake) { f.audience = "other" },
		"extra access":     func(f *fake) { f.scope += " " + scopePrefix + "drive" },
		"less access":      func(f *fake) { f.scope = "openid" },
		"no refresh token": func(f *fake) { f.refresh = "" },
		"error":            func(f *fake) { f.error = "invalid_grant" },
		"redirect":         func(f *fake) { f.code = 307 },
	} {
		t.Run(name, func(t *testing.T) {
			f, p := newFake(t)
			change(f)
			if _, err := signIn(t, f, p, func(redirect, state string) { get(redirect + "/?code=good-code&state=" + state) }); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	f, p := newFake(t)
	if _, err := signIn(t, f, p, func(redirect, state string) { get(redirect + "/?error=access_denied&state=" + state) }); err == nil || len(f.forms) != 0 {
		t.Fatal("cancelled sign-in went on")
	}
	if _, err := signIn(t, f, p, func(redirect, state string) { get(redirect + "/?code=stolen&state=" + state) }); err == nil {
		t.Fatal("wrong code accepted")
	}
}

var sealedSecret = []byte(`{"client_id":"fake-client","client_secret":"fake-secret","refresh_token":"fake-refresh-token"}`)

func TestOpenChecksExactAccess(t *testing.T) {
	f, p := newFake(t)
	access, err := p.Open(context.Background(), "gmail-read", sealedSecret)
	if err != nil || access.Life != 99*time.Second || f.forms[0].Get("refresh_token") != "fake-refresh-token" {
		t.Fatal(err)
	}
	if _, err := p.Open(context.Background(), "drive-write", sealedSecret); err == nil {
		t.Fatal("wrong level accepted")
	}
	for _, code := range []int{307, 401, 500} {
		f.code = code
		if _, err := p.Open(context.Background(), "gmail-read", sealedSecret); err == nil {
			t.Fatal(code)
		}
	}
	if strings.Join(f.paths, " ") != "/token /token /token /token /token" {
		t.Fatal(f.paths)
	}
}

func TestRevoke(t *testing.T) {
	f, p := newFake(t)
	if err := p.Revoke(context.Background(), sealedSecret); err != nil || f.paths[0] != "/revoke" || f.forms[0].Get("token") != "fake-refresh-token" {
		t.Fatal(err)
	}
	f.error = "invalid_token"
	if err := p.Revoke(context.Background(), sealedSecret); err != nil {
		t.Fatal("already cancelled should count")
	}
	f.error = "server_error"
	if p.Revoke(context.Background(), sealedSecret) == nil {
		t.Fatal("unconfirmed")
	}
	if !strings.Contains(p.RevokeText(), "ALL Google access set up here") {
		t.Fatal(p.RevokeText())
	}
}

const toolList = "https://developers.google.com/workspace/guides/mcp-server-tools as read on 2026-12-28"

func TestToolNamesMatchTheListWeRead(t *testing.T) {
	current := strings.Fields("copy_file create_file download_file_content get_file_metadata get_file_permissions get_shared_drive_metadata list_file_revisions list_recent_files list_shared_drives read_file_content search_files trash_file update_file")
	reads := strings.Fields("download_file_content get_file_metadata list_recent_files read_file_content search_files")
	for _, name := range []string{"drive-read", "drive-write"} {
		tools := " " + levels[name].tools + " "
		for _, tool := range strings.Fields(tools) {
			if !strings.Contains(" "+strings.Join(current, " ")+" ", " "+tool+" ") {
				t.Fatal(name, tool, "is not in", toolList)
			}
		}
		for _, tool := range reads {
			if !strings.Contains(tools, " "+tool+" ") {
				t.Fatal(name, "lacks", tool)
			}
		}
	}
	if strings.Join(strings.Fields(levels["drive-read"].tools), " ") == levels["drive-write"].tools || len(strings.Fields(levels["drive-read"].tools)) != len(reads) {
		t.Fatal("drive-read allows a write")
	}
}
