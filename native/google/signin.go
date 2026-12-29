package google

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Client struct {
	ID      string `json:"client_id"`
	Secret  string `json:"client_secret"`
	Account string `json:"account"`
}

func random() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func (p *Provider) SignIn(ctx context.Context, name string, c Client, browse func(string) error) ([]byte, error) {
	if _, ok := levels[name]; !ok {
		return nil, errors.New("unknown access level")
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	state, verifier := random(), random()
	challenge := sha256.Sum256([]byte(verifier))
	redirect := "http://" + l.Addr().String()
	codes := make(chan string, 1)
	server := &http.Server{ReadHeaderTimeout: 3 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.Method != http.MethodGet || r.URL.Path != "/" || r.Host != l.Addr().String() || subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 {
			http.Error(w, "Not expected.", http.StatusBadRequest)
			return
		}
		select {
		case codes <- q.Get("code"):
		default:
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("Go back to Terminal to see whether the sign-in worked. You can close this tab."))
	})}
	go func() { _ = server.Serve(l) }()
	defer func() {
		stop, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = server.Shutdown(stop)
	}()
	link := p.auth + "?" + url.Values{
		"client_id": {c.ID}, "redirect_uri": {redirect}, "response_type": {"code"},
		"scope": {strings.Join(scopes(name), " ")}, "state": {state},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"}, "access_type": {"offline"}, "prompt": {"consent select_account"},
	}.Encode()
	if err := browse(link); err != nil {
		return nil, errors.New("the browser did not open")
	}
	var code string
	select {
	case code = <-codes:
	case <-ctx.Done():
		return nil, errors.New("sign-in timed out")
	}
	if code == "" {
		return nil, errors.New("the sign-in was cancelled")
	}
	t, err := p.token(ctx, name, url.Values{"client_id": {c.ID}, "client_secret": {c.Secret}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {redirect}, "grant_type": {"authorization_code"}})
	if err != nil {
		return nil, err
	}
	who, err := email(t.ID, c.ID)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(who, c.Account) {
		return nil, errors.New("a different Google account signed in; nothing was saved")
	}
	if t.Refresh == "" {
		return nil, errors.New("Google did not send a lasting sign-in")
	}
	return json.Marshal(Credential{ID: c.ID, Secret: c.Secret, Refresh: t.Refresh})
}
