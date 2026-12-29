package google

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"approval/core"
	"approval/mcpproxy"
)

type level struct {
	host   string
	scopes string
	tools  string
}

var order = []string{"gmail-read", "calendar-read", "drive-read", "drive-write"}

var levels = map[string]level{
	"gmail-read":    {"gmail", "gmail.readonly", "search_threads get_thread get_message list_labels list_drafts get_draft list_filters"},
	"calendar-read": {"calendar", "calendar.calendarlist.readonly calendar.events.freebusy calendar.events.readonly", "list_calendars list_events search_events get_event suggest_time"},
	"drive-read":    {"drive", "drive.readonly", "search_files list_recent_files get_file_metadata read_file_content download_file_content"},
	"drive-write":   {"drive", "drive.file", "search_files list_recent_files get_file_metadata read_file_content download_file_content create_file update_file copy_file"},
}

const scopePrefix = "https://www.googleapis.com/auth/"

var tokenShape = regexp.MustCompile(`^[a-zA-Z0-9._~+/=-]{8,}$`)

type Provider struct {
	Launcher mcpproxy.Launcher
	oauth    string
	auth     string
	upstream func(name string) string
	port     int
	client   *http.Client
}

func New(l mcpproxy.Launcher) *Provider {
	return &Provider{
		Launcher: l,
		oauth:    "https://oauth2.googleapis.com",
		auth:     "https://accounts.google.com/o/oauth2/v2/auth",
		upstream: func(name string) string { return "https://" + levels[name].host + "mcp.googleapis.com/mcp/v1" },
		port:     49701,
		client: &http.Client{
			Timeout:       10 * time.Second,
			Transport:     &http.Transport{Proxy: nil, TLSHandshakeTimeout: 5 * time.Second, ForceAttemptHTTP2: true},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

type Credential struct {
	ID      string `json:"client_id"`
	Secret  string `json:"client_secret"`
	Refresh string `json:"refresh_token"`
}

func scopes(name string) []string {
	out := []string{"openid", scopePrefix + "userinfo.email"}
	for _, s := range strings.Fields(levels[name].scopes) {
		out = append(out, scopePrefix+s)
	}
	slices.Sort(out)
	return out
}

func sameScopes(name, got string) bool {
	have := strings.Fields(got)
	slices.Sort(have)
	return slices.Equal(slices.Compact(have), scopes(name))
}

func (p *Provider) Levels() []string { return order }

func (p *Provider) NeedsLive() bool { return true }

func (p *Provider) RevokeText() string {
	return "Cancel ALL Google access set up here: Gmail, Calendar and Drive. Each needs a new sign-in afterwards."
}

func parse(secret []byte) (Credential, error) {
	var c Credential
	if err := core.Decode(secret, &c); err != nil || c.ID == "" || c.Secret == "" || c.Refresh == "" {
		return c, errors.New("invalid Google credential")
	}
	return c, nil
}

func (p *Provider) Check(_ string, secret []byte) error {
	_, err := parse(secret)
	return err
}

type tokens struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
	Type    string `json:"token_type"`
	Scope   string `json:"scope"`
	Expires int    `json:"expires_in"`
	ID      string `json:"id_token"`
}

func (p *Provider) post(ctx context.Context, path string, form url.Values) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.oauth+path, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := p.client.Do(req)
	if err != nil {
		return 0, nil, errors.New("Google could not be reached")
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 65536))
	return res.StatusCode, body, err
}

func (p *Provider) token(ctx context.Context, name string, form url.Values) (tokens, error) {
	var t tokens
	code, body, err := p.post(ctx, "/token", form)
	if err != nil {
		return t, err
	}
	if code != http.StatusOK || json.Unmarshal(body, &t) != nil {
		return t, errors.New("Google refused the sign-in")
	}
	if !sameScopes(name, t.Scope) {
		return t, errors.New("Google granted different access than this level needs")
	}
	if !strings.EqualFold(t.Type, "bearer") || t.Expires < 1 || len(t.Access) > 4096 || !tokenShape.MatchString(t.Access) {
		return t, errors.New("Google sent an unexpected answer")
	}
	return t, nil
}

func (p *Provider) Open(ctx context.Context, name string, secret []byte) (core.Access, error) {
	c, err := parse(secret)
	if err != nil {
		return core.Access{}, err
	}
	t, err := p.token(ctx, name, url.Values{"client_id": {c.ID}, "client_secret": {c.Secret}, "refresh_token": {c.Refresh}, "grant_type": {"refresh_token"}})
	if err != nil {
		return core.Access{}, err
	}
	if t.Access == c.Refresh {
		return core.Access{}, errors.New("Google sent an unexpected answer")
	}
	route := mcpproxy.Route{Name: name, Port: p.port + slices.Index(order, name), Upstream: p.upstream(name), Tools: strings.Fields(levels[name].tools)}
	return core.Access{
		Life: time.Duration(t.Expires) * time.Second,
		Start: func(ctx context.Context, until time.Time, record func(core.Row) error) (core.Running, error) {
			return p.Launcher.Start(ctx, route, t.Access, until, record)
		},
	}, nil
}

func (p *Provider) Revoke(ctx context.Context, secret []byte) error {
	c, err := parse(secret)
	if err != nil {
		return err
	}
	code, body, err := p.post(ctx, "/revoke", url.Values{"token": {c.Refresh}})
	if err != nil {
		return err
	}
	var answer struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(body, &answer)
	if code == http.StatusOK || code == http.StatusBadRequest && answer.Error == "invalid_token" {
		return nil
	}
	return errors.New("Google did not confirm")
}

func email(idToken, client string) (string, error) {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return "", errors.New("Google did not say which account signed in")
	}
	data, err := base64.RawURLEncoding.DecodeString(parts[1])
	var claims struct {
		Audience string `json:"aud"`
		Email    string `json:"email"`
		Verified bool   `json:"email_verified"`
	}
	if err != nil || json.Unmarshal(data, &claims) != nil || claims.Audience != client || !claims.Verified || claims.Email == "" {
		return "", errors.New("Google did not say which account signed in")
	}
	return claims.Email, nil
}
