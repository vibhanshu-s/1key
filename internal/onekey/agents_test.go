package onekey

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"1api.local/core/internal/browser"
	"1api.local/core/internal/canary"
	"1api.local/core/internal/gateway"
	"1api.local/core/internal/mockupstream"
	"1api.local/core/internal/procpeer"
)

// testPage is a 1Key window as the server sees it.
type testPage struct {
	t    *testing.T
	s    *stack
	hc   *http.Client
	csrf string
	key  []byte
}

func openPage(t *testing.T, s *stack, jar http.CookieJar) *testPage {
	t.Helper()
	p := &testPage{t: t, s: s}
	at := s.ctl.prefix
	if jar == nil {
		jar, _ = cookiejar.New(nil)
		at = mustURI(t, s.ctl.NewLoginURL())
	}
	p.hc = &http.Client{Jar: jar}
	resp, err := p.hc.Get(s.ctlSrv.URL + at)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	p.csrf = between(string(b), `name="1key-csrf" content="`, `"`)
	if p.key, err = hex.DecodeString(between(string(b), `name="1key-seal" content="`, `"`)); err != nil || len(p.key) != 32 {
		t.Fatalf("no page key: %v", err)
	}
	return p
}

func (p *testPage) post(path string, body any) []byte {
	p.t.Helper()
	j, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", p.s.ctlSrv.URL+p.s.ctl.prefix+"api/"+path, bytes.NewReader(j))
	req.Header.Set(csrfHeader, p.csrf)
	r, err := p.hc.Do(req)
	if err != nil {
		p.t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return b
}

func (p *testPage) do(method, path string, in, out any) int {
	p.t.Helper()
	var ch struct{ Challenge string }
	_ = json.Unmarshal(p.post("challenge", map[string]string{}), &ch)
	body, _ := json.Marshal(in)
	plain, _ := json.Marshal(sealedRequest{Method: method, Path: path, Body: body})
	data, _ := seal(p.key, reqSealLabel+ch.Challenge, plain)
	var env sealedEnvelope
	_ = json.Unmarshal(p.post("sealed", sealedEnvelope{Challenge: ch.Challenge, Data: data}), &env)
	b, err := unseal(p.key, replyLabel(ch.Challenge, data), env.Data)
	if err != nil {
		p.t.Fatalf("%s: %v", path, err)
	}
	var r sealedReply
	if err := json.Unmarshal(b, &r); err != nil {
		p.t.Fatal(err)
	}
	if out != nil && r.Status < 400 {
		if err := json.Unmarshal(r.Body, out); err != nil {
			p.t.Fatal(err)
		}
	}
	return r.Status
}

func (p *testPage) open(pass string) int {
	return p.do("POST", "open", map[string]string{"passphrase": pass}, nil)
}

type pageState struct {
	Setup, Open bool
	Damaged     bool
	Agents      []AgentInfo
	Asks        []AskInfo
}

func agentStack(t *testing.T) (*stack, *fakeBinder) {
	t.Helper()
	s := newStack(t)
	fb := &fakeBinder{owner: procpeer.Proc{PID: 777, PPID: 1, Start: 5}, allowed: true, alive: true}
	s.svc.binder = fb
	s.svc.askPatience = 150 * time.Millisecond
	ap, err := gateway.NewProxy(gateway.ProxyOptions{Resolver: s.svc.AgentResolver(), RootCAs: s.up.Pool, DialOverride: s.up.DialOverride, Port: s.port})
	if err != nil {
		t.Fatal(err)
	}
	s.ctl.SetApp(AppOptions{AgentProxy: ap})
	return s, fb
}

func TestGuessSiteAndLinks(t *testing.T) {
	for link, want := range map[string]SiteGuess{
		"https://platform.openai.com/api-keys": {Site: "platform.openai.com", Name: "openai", Provider: "openai", APIHost: "api.openai.com", Known: true},
		"github.com/login":                     {Site: "github.com", Name: "github", Provider: "custom", APIHost: "api.github.com", Known: true},
		"http://Login.Example.co.uk/a?b=c#d":   {Site: "login.example.co.uk", Name: "example-co", Provider: "custom", APIHost: "login.example.co.uk"},
		"https://api.example.com":              {Site: "api.example.com", Name: "example", Provider: "custom", APIHost: "api.example.com"},
	} {
		g, err := GuessSite(link)
		if err != nil || g.Site != want.Site || g.Name != want.Name || g.Provider != want.Provider || g.APIHost != want.APIHost || g.Known != want.Known || !strings.HasPrefix(g.Link, "https://") || !nameRE.MatchString(g.Name) {
			t.Errorf("%s: %+v %v", link, g, err)
		}
	}
	for _, bad := range []string{"", "javascript:alert(1)", "file:///c:/x", "https://127.0.0.1/", "https://localhost/", "https://a:b@example.com/", "https://example.com:8443/", "ftp://example.com", "https://exa mple.com"} {
		if _, err := GuessSite(bad); !errors.Is(err, ErrBadLink) {
			t.Errorf("accepted %q", bad)
		}
	}
	for host, ok := range map[string]bool{"login.shop.test": true, "shop.test": true, "a.login.shop.test": true, "x.shop.test": true, "evilshop.test": false, "shop.test.evil.test": false, "test": false} {
		if sameSite("login.shop.test", host) != ok {
			t.Errorf("sameSite %s", host)
		}
	}
}

func TestLoginIsStoredEncryptedAndNeverAKey(t *testing.T) {
	ctx := context.Background()
	s, _ := agentStack(t)
	pw, name := canary.NewRegistered("login-pw"), "owner-name@example.test"
	k, err := s.svc.AddLogin(ctx, "shop", "https://api.example.test/login?next=1", LoginInput{Username: name, Password: pw.Value})
	if err != nil || k.Kind != KindLogin || k.UpstreamHost != "api.example.test" {
		t.Fatalf("%+v %v", k, err)
	}
	// It cannot be used as an API key by any route.
	if tok, _, err := s.svc.IssuePlaceholder(ctx, "shop", t.TempDir(), 0); err == nil {
		if code, _ := callProxy(t, s.proxy.URL+"/shop", tok); code == 200 {
			t.Fatal("a login went out as an API key")
		}
	}
	if _, err := s.svc.StartRun(ctx, testPeer, RunRequest{Keys: []string{"shop"}}, s.port); !errors.Is(err, ErrIsLogin) {
		t.Fatalf("exec: %v", err)
	}
	if _, err := s.svc.UseProject(ctx, t.TempDir(), []string{"shop"}, 0, s.port); !errors.Is(err, ErrIsLogin) {
		t.Fatalf("use: %v", err)
	}
	if err := s.svc.RotateKey(ctx, "shop", "api.example.test", []byte("sk-something-else")); !errors.Is(err, ErrIsLogin) {
		t.Fatalf("rotate: %v", err)
	}
	if _, err := s.svc.AddKey(ctx, AddKeyRequest{Name: "x", Provider: "custom", Host: "api.example.test", Auth: "login", Secret: []byte("sk-12345678")}); err == nil {
		t.Fatal("API key saved with the login marker")
	}
	// Editing keeps the username when none is given, and needs the shown host.
	if err := s.svc.EditLogin(ctx, "shop", "evil.example.test", LoginInput{Username: "", Password: "new-password"}); !errors.Is(err, ErrHostChanged) {
		t.Fatalf("edit: %v", err)
	}
	pw2 := canary.NewRegistered("login-pw2")
	if err := s.svc.EditLogin(ctx, "shop", "api.example.test", LoginInput{Username: "", Password: pw2.Value}); err != nil {
		t.Fatal(err)
	}
	a := &agentSession{id: "a", allowed: map[string]bool{"shop": true}, ended: make(chan struct{})}
	s.svc.agents.byID = map[string]*agentSession{"a": a}
	if err := s.svc.useLogin(ctx, a, "shop", func(_ context.Context, l loginSecret) error {
		if l.Username != name || l.Password != pw2.Value || l.URL != "https://api.example.test/login?next=1" {
			t.Error("login changed")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// An email address on its own can be added later, and nothing else changes.
	now := func() (got loginSecret) {
		t.Helper()
		a.allowed["shop"] = true // a change ends the permission
		if err := s.svc.useLogin(ctx, a, "shop", func(_ context.Context, l loginSecret) error { got = l; return nil }); err != nil {
			t.Fatal(err)
		}
		return got
	}
	for _, c := range []struct {
		in          LoginInput
		email, user string
	}{
		{LoginInput{Username: "shop_owner"}, name, "shop_owner"},
		{LoginInput{Email: "second@example.test"}, "second@example.test", "shop_owner"},
		{LoginInput{Username: "third@example.test"}, "third@example.test", "shop_owner"},
	} {
		if err := s.svc.EditLogin(ctx, "shop", "api.example.test", c.in); err != nil {
			t.Fatal(err)
		}
		if l := now(); l.Email != c.email || l.Username != c.user || l.Password != pw2.Value {
			t.Errorf("after %+v: %q %q", c.in, l.Email, l.Username)
		}
	}
	if err := s.svc.EditLogin(ctx, "shop", "api.example.test", LoginInput{Username: " "}); !errors.Is(err, ErrNoChange) {
		t.Errorf("nothing to change: %v", err)
	}
	if _, err := s.svc.AddLogin(ctx, "bad", "https://shop.test/", LoginInput{Email: "shop_owner", Password: "goodpass"}); !errors.Is(err, ErrBadEmail) {
		t.Errorf("not an email address: %v", err)
	}
	for _, l := range [][2]string{{"u", "abc"}, {"u", strings.Repeat("x", 1025)}, {"u\n", "goodpass"}, {"u", "bad\npass"}} {
		if _, err := s.svc.AddLogin(ctx, "bad", "https://shop.test/", LoginInput{Username: l[0] + "\nx", Password: l[1]}); err == nil {
			t.Errorf("accepted %q", l)
		}
	}
	_ = s.svc.Close()
	var outs []canary.SurfaceOutput
	_ = filepath.Walk(s.svc.dir, func(p string, i os.FileInfo, err error) error {
		if err == nil && !i.IsDir() {
			b, _ := os.ReadFile(p)
			outs = append(outs, canary.SurfaceOutput{Surface: p, Text: string(b)})
			if bytes.Contains(b, []byte(name)) {
				t.Errorf("username in %s", p)
			}
		}
		return nil
	})
	if leaks := canary.ScanOutputs(outs, pw, pw2); len(leaks) > 0 {
		t.Fatalf("password on disk: %v", leaks)
	}
}

// Only a page where the passphrase was entered can do anything.
func TestPageNeedsPassphrase(t *testing.T) {
	s, _ := agentStack(t)
	p := openPage(t, s, nil)
	if err := s.svc.EndAgent(context.Background(), "none"); !errors.Is(err, ErrNoAgent) {
		t.Fatal(err)
	}
	closed := func(p *testPage, why string) {
		t.Helper()
		for _, c := range []struct{ m, path string }{{"GET", "keys"}, {"POST", "keys"}, {"POST", "logins"}, {"POST", "guess"}, {"GET", "audit"}, {"POST", "asks/x/allow"}, {"POST", "agents/x/end"}, {"POST", "keys/a/revoke"}, {"POST", "lock"}, {"POST", "use"}} {
			if code := p.do(c.m, c.path, map[string]string{}, nil); code != 401 {
				t.Errorf("%s: %s %s answered %d", why, c.m, c.path, code)
			}
		}
		var st pageState
		if p.do("GET", "state", nil, &st) != 200 || st.Open || st.Agents != nil {
			t.Errorf("%s: state %+v", why, st)
		}
	}
	closed(p, "before the passphrase")
	if code := p.open("not-the-passphrase"); code != 401 {
		t.Fatalf("wrong passphrase: %d", code)
	}
	time.Sleep(600 * time.Millisecond) // guessing is slowed down
	if code := p.open(testPass); code != 200 {
		t.Fatalf("open: %d", code)
	}
	if code := p.do("GET", "keys", nil, nil); code != 200 {
		t.Fatalf("after the passphrase: %d", code)
	}
	// Whoever loads the page with the same cookie starts closed.
	closed(openPage(t, s, p.hc.Jar), "second page, same cookie")
	// Locking closes every page, also after someone unlocks elsewhere.
	if code := p.do("POST", "lock", nil, nil); code != 200 {
		t.Fatal(code)
	}
	if err := s.svc.Unlock(context.Background(), []byte(testPass)); err != nil {
		t.Fatal(err)
	}
	closed(p, "after a lock")
}

func TestAgentNeedsPermission(t *testing.T) {
	ctx := context.Background()
	s, fb := agentStack(t)
	key := canary.NewRegistered("agent-key")
	if _, err := s.svc.AddKey(ctx, AddKeyRequest{Name: "openai", Provider: "openai", Secret: fakeKey(key)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.svc.AddLogin(ctx, "shop", "https://api.example.test/login", LoginInput{Username: "me", Password: "FAKE-password"}); err != nil {
		t.Fatal(err)
	}
	cl := controlClient(t, s, "") // all `1key mcp` has: the control token
	page := openPage(t, s, nil)
	if page.open(testPass) != 200 {
		t.Fatal("open")
	}
	connect := func() string {
		t.Helper()
		var r struct{ Agent string }
		if err := cl.Do(ctx, "POST", "agent/connect", map[string]string{"name": "open code\n<b>"}, &r); err != nil {
			t.Fatal(err)
		}
		return r.Agent
	}
	yes := map[string]any{"passphrase": testPass}
	id := connect()
	call := func(account, addr string, hdr map[string]string) (APIReply, error) {
		var r APIReply
		err := cl.Do(ctx, "POST", "agent/request", agentCall{Agent: id, Account: account, Request: APIRequest{URL: addr, Headers: hdr}}, &r)
		return r, err
	}
	is := func(err, want error) {
		t.Helper()
		if err == nil || err.Error() != want.Error() {
			t.Fatalf("got %v, want %v", err, want)
		}
	}
	ask := func() AskInfo {
		t.Helper()
		var st pageState
		page.do("GET", "state", nil, &st)
		if len(st.Asks) != 1 {
			t.Fatalf("asks: %+v", st.Asks)
		}
		return st.Asks[0]
	}
	seen := func() int { return s.up.Count() }

	n := seen()
	_, err := call("openai", "/v1/echo-key", nil)
	is(err, ErrAskPending)
	q := ask()
	if q.Agent != "open-codeb" || q.Item != "openai" || q.Site != "api.openai.com" {
		t.Fatalf("%+v", q)
	}
	// The agent (control token) cannot answer for the user.
	for _, path := range []string{"asks/" + q.ID + "/allow", "agents/" + id + "/end", "open", "state", "setup"} {
		if err := cl.send(ctx, "POST", path, map[string]string{"passphrase": testPass}, nil); err == nil {
			t.Fatalf("the control token could %s", path)
		}
	}
	sealedCLI := controlClient(t, s, testPass)
	if err := sealedCLI.Do(ctx, "POST", "asks/"+q.ID+"/allow", nil, nil); err == nil {
		t.Fatal("only the window may allow")
	}
	_, err = call("openai", "/v1/echo-key", nil)
	is(err, ErrAskPending)
	if ask().ID != q.ID || seen() != n {
		t.Fatal("asked twice, or used before permission")
	}
	for _, wrong := range []any{nil, map[string]string{"passphrase": ""}, map[string]string{"passphrase": "not-the-passphrase"}} {
		if page.do("POST", "asks/"+q.ID+"/allow", wrong, nil) == 200 { // a click alone, however made
			t.Fatal("allowed without the passphrase")
		}
		time.Sleep(700 * time.Millisecond)
	}
	if page.do("POST", "asks/"+q.ID+"/allow", yes, nil) != 200 {
		t.Fatal("allow")
	}
	r, err := call("openai", "/v1/echo-key?x=1", map[string]string{"Authorization": "Bearer mine", "X-Api-Key": "mine", "X-Extra": "yes", "Origin": "https://a.test"})
	if err != nil || r.Status != 200 {
		t.Fatalf("%+v %v", r, err)
	}
	last := s.up.Last()
	if mockupstream.ReceivedKey(last.Header) != "sk-"+key.Value || last.Host != "api.openai.com" || last.Path != "/v1/echo-key" || last.Query != "x=1" || last.Header.Get("X-Extra") != "yes" || last.Header.Get("X-Api-Key") != "" {
		t.Fatalf("wrong request reached the provider: %s %s", last.Host, last.Path)
	}
	if j, _ := json.Marshal(r); strings.Contains(string(j), key.Value) {
		t.Fatal("the agent received the key")
	}
	n = seen()
	for _, addr := range []string{"https://evil.example.test/", "http://api.openai.com/v1", "//evil.example.test/x", "v1/models", "https://u:p@api.openai.com/", "/../shop/x"} {
		if r, err := call("openai", addr, nil); err == nil && r.Status == 200 {
			t.Errorf("accepted %q", addr)
		}
	}
	_, err = call("nothing", "/", nil)
	is(err, ErrNoItem)
	if _, err = call("shop", "/", nil); err == nil || !strings.Contains(err.Error(), "sign_in") {
		t.Fatalf("login used as key: %v", err)
	}
	if seen() != n {
		t.Fatal("a refused request was sent")
	}
	// A copied session id does not work from another program.
	fb.set(false, true)
	_, err = call("openai", "/v1/models", nil)
	is(err, ErrNoAgent)
	fb.set(true, true)

	// "Don't allow" lasts, without another question.
	err = cl.Do(ctx, "POST", "agent/signin", agentCall{Agent: id, Account: "shop"}, nil)
	is(err, ErrAskPending)
	if page.do("POST", "asks/"+ask().ID+"/deny", nil, nil) != 200 {
		t.Fatal("deny")
	}
	err = cl.Do(ctx, "POST", "agent/signin", agentCall{Agent: id, Account: "shop"}, nil)
	is(err, ErrDenied)
	// Reconnecting does not get around it; the user can lift it.
	id2, old := connect(), id
	err = cl.Do(ctx, "POST", "agent/signin", agentCall{Agent: id2, Account: "shop"}, nil)
	is(err, ErrDenied)
	if page.do("POST", "agents/"+id2+"/ask-again", nil, nil) != 200 {
		t.Fatal("ask again")
	}
	err = cl.Do(ctx, "POST", "agent/signin", agentCall{Agent: id2, Account: "shop"}, nil)
	is(err, ErrAskPending)
	page.do("POST", "agents/"+id2+"/end", nil, nil)
	id = old

	// Expiring the key, ending the agent, or its program ending, all stop it.
	other := connect()
	if page.do("POST", "agents/"+other+"/end", nil, nil) != 200 {
		t.Fatal("end")
	}
	if err := s.svc.RevokeKey(ctx, "openai"); err != nil {
		t.Fatal(err)
	}
	_, err = call("openai", "/v1/models", nil)
	is(err, ErrNoItem)
	if _, err := s.svc.AddKey(ctx, AddKeyRequest{Name: "again", Provider: "openai", Secret: fakeKey(key)}); err != nil {
		t.Fatal(err)
	}
	_, err = call("again", "/v1/models", nil)
	is(err, ErrAskPending)
	page.do("POST", "asks/"+ask().ID+"/allow", yes, nil)
	if _, err = call("again", "/v1/models", nil); err != nil {
		t.Fatal(err)
	}
	fb.set(true, false)
	if s.svc.AgentsActive(ctx) {
		t.Fatal("agent outlived its program")
	}
	fb.set(true, true)
	id = connect()
	_, err = call("again", "/v1/models", nil)
	is(err, ErrAskPending) // a new session starts with nothing
	page.do("POST", "asks/"+ask().ID+"/allow", yes, nil)
	s.svc.Lock()
	_ = s.svc.Unlock(ctx, []byte(testPass))
	_, err = call("again", "/v1/models", nil)
	is(err, ErrNoAgent)

	aud, _ := s.svc.Audit(ctx, 200)
	j, _ := json.Marshal(aud)
	for _, want := range []string{"onekey.agent_allowed", "onekey.agent_denied", "agent:open-codeb"} {
		if !strings.Contains(string(j), want) {
			t.Errorf("activity has no %s", want)
		}
	}
	if strings.Contains(string(j), key.Value) || strings.Contains(string(j), "FAKE-password") {
		t.Fatal("secret in the activity log")
	}
}

func TestPermissionWaitsForClickAndLockIsInstant(t *testing.T) {
	ctx := context.Background()
	s, _ := agentStack(t)
	s.svc.askPatience = 10 * time.Second
	if _, err := s.svc.AddKey(ctx, AddKeyRequest{Name: "openai", Provider: "openai", Secret: []byte("sk-testtesttesttest0011")}); err != nil {
		t.Fatal(err)
	}
	told := make(chan struct{}, 4)
	s.svc.SetAgentHooks(func() { told <- struct{}{} }, nil)
	cl := controlClient(t, s, "")
	var c struct{ Agent string }
	if err := cl.Do(ctx, "POST", "agent/connect", map[string]string{"name": "a"}, &c); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	start := func() {
		go func() {
			done <- cl.Do(ctx, "POST", "agent/request", agentCall{Agent: c.Agent, Account: "openai", Request: APIRequest{URL: "/v1/models"}}, nil)
		}()
		<-told
	}
	start()
	_, asks := s.svc.Agents(ctx)
	if len(asks) != 1 {
		t.Fatal(asks)
	}
	if err := s.svc.Decide(ctx, asks[0].ID, Answer{Allow: true}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil { // the waiting call simply continues
		t.Fatal(err)
	}
	s.svc.forgetItem("openai")
	start()
	at := time.Now()
	s.svc.Lock()
	if time.Since(at) > time.Second {
		t.Fatal("lock waited for an agent")
	}
	if err := <-done; err == nil {
		t.Fatal("allowed by locking")
	}
}

func TestSetupInWindow(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new")
	s := newStack(t)
	c := NewControlServer(nil, s.port, "tok")
	s.ctl = c
	s.ctlSrv.Config.Handler = c
	c.SetPort(mustPort(t, s.ctlSrv.URL))
	made := 0
	c.SetApp(AppOptions{Setup: func(ctx context.Context, pass []byte, _ bool) (*Service, error) {
		made++
		if err := Init(ctx, dir, pass); err != nil {
			return nil, err
		}
		n, err := Open(ctx, dir, Options{})
		if err != nil {
			return nil, err
		}
		t.Cleanup(func() { _ = n.Close() })
		return n, n.Unlock(ctx, pass)
	}})
	p := openPage(t, s, nil)
	var st pageState
	if p.do("GET", "state", nil, &st) != 200 || !st.Setup || st.Open {
		t.Fatalf("%+v", st)
	}
	for _, path := range []string{"keys", "open", "lock"} {
		if code := p.do("POST", path, map[string]string{"passphrase": testPass}, nil); code < 400 {
			t.Fatalf("%s before setup: %d", path, code)
		}
	}
	if code := p.do("POST", "setup", map[string]string{"passphrase": "short"}, nil); code != 400 {
		t.Fatalf("weak passphrase: %d", code)
	}
	if code := p.do("POST", "setup", map[string]string{"passphrase": testPass}, nil); code != 200 {
		t.Fatalf("setup: %d", code)
	}
	if code := p.do("POST", "logins", map[string]string{"name": "shop", "link": "shop.test/login", "username": "u", "password": "FAKE-password"}, nil); code != 200 {
		t.Fatalf("first item: %d", code)
	}
	if code := p.do("POST", "setup", map[string]string{"passphrase": "another-passphrase"}, nil); code < 400 || made != 2 {
		t.Fatalf("set up twice: %d (%d)", code, made)
	}
}

func mustPort(t *testing.T, raw string) int {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if _, err := json.Number(u.Port()).Int64(); err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal([]byte(u.Port()), &n)
	return n
}

// Review M1 and M3: whatever a page does with the login, and wherever the
// agent starts reading, nothing of it comes through.
func TestLoginCleaner(t *testing.T) {
	l := loginSecret{Username: "Alice.Owner@example.test", Password: "P@ss!w  ord1\"é"}
	c := newLoginCleaner(l)
	enc := func(s string) string { return url.QueryEscape(s) }
	js := func(s string) string { b, _ := json.Marshal(s); return strings.Trim(string(b), `"`) }
	lines := func(s string) string { return strings.Join(strings.Split(s, ""), "\n") }
	rev := func(s string) string {
		r := []rune(s)
		slices.Reverse(r)
		return string(r)
	}
	for name, form := range map[string]string{
		"query twice": enc(enc(l.Password)), "plain": l.Password, "collapsed spaces": strings.Join(strings.Fields(l.Password), " "), "upper": strings.ToUpper(l.Password), "query": enc(l.Password), "path": url.PathEscape(l.Password),
		"lower-case escapes": strings.ToLower(enc(l.Password)), "browser query": "P@ss!w++ord1%22%C3%A9", "json": js(l.Password), "one per line": lines(l.Password), "backwards": rev(l.Password),
		"html": html.EscapeString(l.Password), "php": strings.ReplaceAll(l.Password, `"`, "&#034;"), "user": l.Username, "user lower": strings.ToLower(l.Username), "user query": enc(strings.ToLower(l.Username)), "before @": "alice.owner", "user per line": lines(l.Username),
	} {
		got := c.clean("before " + form + " after")
		if got != "before "+removedMark+" after" {
			t.Errorf("%s: %q", name, got)
		}
	}
	both := newLoginCleaner(loginSecret{Username: "shop_owner", Email: "alice.w@example.test", Password: "correct horse"})
	if got := both.clean("shop_owner, ALICE.W@example.test, alice.w"); got != removedMark+", "+removedMark+", "+removedMark {
		t.Errorf("email and username: %q", got)
	}
	// An accent saved as a character of its own; pages have it joined.
	d := newLoginCleaner(loginSecret{Password: "Ma\u0308rchen-55"})
	for _, form := range []string{"M\u00e4rchen-55", "Ma\u0308rchen-55", enc("M\u00e4rchen-55"), enc("Ma\u0308rchen-55"), `M\u00e4rchen-55`} {
		if got := d.clean("x " + form + " y"); got != "x "+removedMark+" y" {
			t.Errorf("accent: %q", got)
		}
	}
	// A password inside the username leaves nothing of the username.
	if got := newLoginCleaner(loginSecret{Username: "bobsmith77@x.test", Password: "smith77"}).clean("hi bobsmith77@x.test!"); got != "hi "+removedMark+"!" {
		t.Errorf("%q", got)
	}
	if got := c.clean("Order 17 shipped to 5 Owner Street"); got != "Order 17 shipped to 5 Owner Street" {
		t.Errorf("ordinary text changed: %q", got)
	}
	// Every possible starting point.
	text := c.clean(strings.Repeat("line of page text\n", 1500) + "Signed in as " + l.Username + " / " + l.Password + "\n" + strings.Repeat("more\n", 6000))
	for from := 26900; from < 27200; from++ {
		if p, _ := part(text, from); strings.Contains(p, "lice.Owne") || strings.Contains(p, "ss!w") {
			t.Fatalf("login visible from %d", from)
		}
	}
	var all strings.Builder
	for from := 0; ; {
		p, next := part(text, from)
		all.WriteString(p)
		if from = next; next == 0 {
			break
		}
	}
	if all.String() != text {
		t.Fatal("parts do not add up to the whole page")
	}
	for _, from := range []int{-5, 1 << 40} {
		part(text, from)
	}
}

func TestSharedHostsAreNotOneSite(t *testing.T) {
	for _, c := range [][2]string{{"app.vercel.app", "other.vercel.app"}, {"id.github.io", "x.github.io"}, {"www.co.uk", "bank.co.uk"}} {
		if sameSite(c[0], c[1]) || !sameSite(c[0], c[0]) {
			t.Errorf("%v", c)
		}
	}
}

// Review 2, SF4: asking under ever new names stops after three denials.
func TestDenialsAddUp(t *testing.T) {
	ctx := context.Background()
	s, _ := agentStack(t)
	if _, err := s.svc.AddKey(ctx, AddKeyRequest{Name: "openai", Provider: "openai", Secret: []byte("sk-testtesttesttest0012")}); err != nil {
		t.Fatal(err)
	}
	var last string
	for i := 0; i < 5; i++ {
		id, err := s.svc.ConnectAgent(ctx, testPeer, "a")
		if err != nil {
			t.Fatal(err)
		}
		last = id
		s.svc.agents.byID[id].program = strings.Repeat("x", i+1)
		_, err = s.svc.permit(ctx, s.svc.agents.byID[id], "openai", KindAPI)
		if want := map[bool]error{true: ErrAskPending, false: ErrDenied}[i < 3]; !errors.Is(err, want) {
			t.Fatalf("attempt %d: %v", i, err)
		}
		if _, asks := s.svc.Agents(ctx); len(asks) == 1 {
			if err := s.svc.Decide(ctx, asks[0].ID, Answer{Allow: false}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := s.svc.AskAgain(last); err != nil {
		t.Fatal(err)
	}
	if _, err := s.svc.permit(ctx, s.svc.agents.byID[last], "openai", KindAPI); !errors.Is(err, ErrAskPending) {
		t.Fatalf("after the user lifted it: %v", err)
	}
}

// Review 2, MF4 and MF5, with a real browser: signing in several times at
// once opens one page, locking is instant and closes everything.
func TestParallelSignInAndLock(t *testing.T) {
	if browser.Find() == "" {
		t.Skip("no Chromium browser installed")
	}
	ctx := context.Background()
	s, _ := agentStack(t)
	b, err := browser.Launch(browser.Options{ProfileDir: filepath.Join(t.TempDir(), "p"), Headless: true, ExtraArgs: []string{"--host-resolver-rules=MAP *:443 " + s.up.Addr(), "--ignore-certificate-errors"}})
	if err != nil {
		t.Fatal(err)
	}
	defer closeBrowser(t, b)
	var mu sync.Mutex
	var pages []*browser.Page
	s.svc.SetAgentHooks(nil, func(ctx context.Context) (*browser.Page, error) {
		p, err := b.NewPage(ctx)
		mu.Lock()
		defer mu.Unlock()
		if p != nil {
			pages = append(pages, p)
		}
		return p, err
	})
	if _, err := s.svc.AddLogin(ctx, "shop", "https://api.example.test/login", LoginInput{Username: "Some.Owner@example.test", Password: "FAKE-password"}); err != nil {
		t.Fatal(err)
	}
	id, err := s.svc.ConnectAgent(ctx, testPeer, "a")
	if err != nil {
		t.Fatal(err)
	}
	s.svc.agents.byID[id].allowed["shop"] = true
	var wg sync.WaitGroup
	var ok atomic.Int32
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := s.svc.AgentSignIn(ctx, testPeer, id, "shop"); err == nil {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	if ok.Load() == 0 || len(pages) != 1 {
		t.Fatalf("%d signed in, %d pages", ok.Load(), len(pages))
	}
	go func() { _, _ = s.svc.AgentPage(ctx, testPeer, id, "shop", PageAction{Do: "read"}) }()
	at := time.Now()
	s.svc.Lock()
	if d := time.Since(at); d > time.Second {
		t.Fatalf("locking took %v", d)
	}
	select {
	case <-pages[0].Ended():
	case <-time.After(5 * time.Second):
		t.Fatal("signed-in page still open after lock")
	}
}

// A4: the managed-policy password-manager warning reaches the agent's sign-in
// note, but only when a password was actually typed into the browser.
func TestSignInNoteCarriesPolicyWarning(t *testing.T) {
	orig := pmPolicyWarning
	t.Cleanup(func() { pmPolicyWarning = orig })

	pmPolicyWarning = func() string { return "" }
	if got := withPolicyWarning("Signed in.", false); got != "Signed in." {
		t.Fatalf("no policy: note changed: %q", got)
	}

	pmPolicyWarning = func() string { return "Chrome has a managed policy forcing its password manager on" }
	got := withPolicyWarning("Signed in.", false)
	if !strings.Contains(got, "managed policy") || !strings.Contains(got, "decline") {
		t.Fatalf("warning not appended: %q", got)
	}
	// An unsent sign-in never touches the browser's password store, so no warning.
	if got := withPolicyWarning("Not signed in.", true); strings.Contains(got, "managed policy") {
		t.Fatalf("warning wrongly added to unsent sign-in: %q", got)
	}
}

func BenchmarkLoginCleaner(b *testing.B) {
	c := newLoginCleaner(loginSecret{Username: "alice.owner@example.test", Password: "correct horse battery staple"})
	text := strings.Repeat("some ordinary page text with words and 12345\n", 600000/45)
	for b.Loop() {
		c.clean(text)
	}
}

// closeBrowser waits for the real end, so that the test's folder is free. An
// overloaded Windows has taken 19 s to end a process.
func closeBrowser(t *testing.T, b *browser.Browser) {
	if !b.CloseWithin(60 * time.Second) {
		t.Error("the browser did not end")
	}
}
