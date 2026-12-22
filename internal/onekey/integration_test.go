package onekey

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"1api.local/core/internal/canary"
	"1api.local/core/internal/gateway"
	"1api.local/core/internal/mockupstream"
)

type stack struct {
	svc     *Service
	up      *mockupstream.Server
	proxy   *httptest.Server
	port    int
	ctl     *ControlServer
	ctlSrv  *httptest.Server
	ctlTok  string
	canKeys map[string]canary.Canary
}

func newStack(t *testing.T) *stack {
	t.Helper()
	svc, _ := newTestService(t)
	up, err := mockupstream.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(up.Close)
	p, err := gateway.NewProxy(gateway.ProxyOptions{Resolver: svc, RootCAs: up.Pool, DialOverride: up.DialOverride})
	if err != nil {
		t.Fatal(err)
	}
	ps := httptest.NewServer(p)
	t.Cleanup(ps.Close)
	port := ps.Listener.Addr().(*net.TCPAddr).Port
	tok := RandomToken()
	ctl := NewControlServer(svc, port, tok)
	cs := httptest.NewServer(ctl)
	t.Cleanup(cs.Close)
	ctl.SetPort(cs.Listener.Addr().(*net.TCPAddr).Port)
	return &stack{svc: svc, up: up, proxy: ps, port: port, ctl: ctl, ctlSrv: cs, ctlTok: tok, canKeys: map[string]canary.Canary{}}
}

func readEnv(t *testing.T, path string) map[string]string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), "="); ok && !strings.HasPrefix(k, "#") {
			out[k] = v
		}
	}
	return out
}

// TestEndToEndAllProvidersThroughEnv: add keys, `use` a project, then act as
// an agent that only reads .env and calls the base URL with the placeholder.
func TestEndToEndAllProvidersThroughEnv(t *testing.T) {
	ctx := context.Background()
	s := newStack(t)
	type pc struct {
		name, provider, host, auth, path string
		hdr                              func(ph string) (string, string)
	}
	cases := []pc{
		{"openai", "openai", "", "", "/chat/completions", func(ph string) (string, string) { return "Authorization", "Bearer " + ph }},
		{"anthropic", "anthropic", "", "", "/v1/messages", func(ph string) (string, string) { return "x-api-key", ph }},
		{"gemini", "gemini", "", "", "/v1beta/models/m:generateContent", func(ph string) (string, string) { return "x-goog-api-key", ph }},
		{"openrouter", "openrouter", "", "", "/chat/completions", func(ph string) (string, string) { return "Authorization", "Bearer " + ph }},
		{"mycorp", "custom", "api.example.test", "bearer", "/v2/infer", func(ph string) (string, string) { return "Authorization", "Bearer " + ph }},
	}
	for _, c := range cases {
		cn := canary.NewRegistered("e2e-" + c.name)
		s.canKeys[c.name] = cn
		if _, err := s.svc.AddKey(ctx, AddKeyRequest{Name: c.name, Provider: c.provider, Host: c.host, Auth: c.auth, Secret: fakeKey(cn)}); err != nil {
			t.Fatalf("add %s: %v", c.name, err)
		}
	}
	proj := t.TempDir()
	res, err := s.svc.UseProject(ctx, proj, nil, 0, s.port)
	if err != nil {
		t.Fatalf("UseProject: %v", err)
	}
	if len(res.Keys) != len(cases) || !res.GitignoreSet {
		t.Fatalf("use result = %+v", res)
	}
	env := readEnv(t, filepath.Join(proj, ".env"))
	gi, _ := os.ReadFile(filepath.Join(proj, ".gitignore"))
	if !strings.Contains(string(gi), ".env") {
		t.Fatal(".env not git-ignored")
	}
	for _, c := range cases {
		spec := SpecForKey(KeyInfo{Name: c.name, Provider: c.provider})
		ph, base := env[spec.EnvKey], env[spec.EnvBase]
		if !IsPlaceholderShape(ph) || !strings.HasPrefix(base, "http://127.0.0.1:"+strconv.Itoa(s.port)+"/"+c.name) {
			t.Fatalf("%s env: key=%q base=%q", c.name, ph, base)
		}
		req, _ := http.NewRequest(http.MethodPost, base+c.path, strings.NewReader(`{"q":1}`))
		hk, hv := c.hdr(ph)
		req.Header.Set(hk, hv)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("%s: status %d %s", c.name, resp.StatusCode, body)
		}
		last := s.up.Last()
		if mockupstream.ReceivedKey(last.Header) != "sk-"+s.canKeys[c.name].Value {
			t.Fatalf("%s: upstream did not receive the real key", c.name)
		}
		wantHost := map[string]string{"openai": "api.openai.com", "anthropic": "api.anthropic.com", "gemini": "generativelanguage.googleapis.com", "openrouter": "openrouter.ai", "mycorp": "api.example.test"}[c.name]
		if last.Host != wantHost {
			t.Fatalf("%s: forwarded to %q", c.name, last.Host)
		}
	}
	// .env and every project file hold no real key.
	var outs []canary.SurfaceOutput
	_ = filepath.Walk(proj, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			b, _ := os.ReadFile(p)
			outs = append(outs, canary.SurfaceOutput{Surface: p, Text: string(b)})
		}
		return nil
	})
	aud, _ := s.svc.Audit(ctx, 1000)
	ab, _ := json.Marshal(aud)
	outs = append(outs, canary.SurfaceOutput{Surface: "audit", Text: string(ab)})
	var cs []canary.Canary
	for _, c := range s.canKeys {
		cs = append(cs, c)
	}
	if leaks := canary.ScanOutputs(outs, cs...); len(leaks) > 0 {
		t.Fatalf("leaks: %v", leaks)
	}
	// Proxy calls are audited with metadata.
	found := false
	for _, e := range aud {
		if e.Event == "onekey.proxy_call" && e.Details["outcome"] == "allowed" && e.Details["status"] == float64(200) {
			found = true
		}
	}
	if !found {
		t.Fatal("no allowed proxy_call audit entry")
	}
	if n, err := s.svc.VerifyAudit(ctx); err != nil || n == 0 {
		t.Fatalf("VerifyAudit = %d, %v", n, err)
	}
}

// TestProxyResponsesNeverCarryRealKey uses the real service: upstream echoes
// the key in body, headers, SSE and error text; the agent must see none.
func TestProxyResponsesNeverCarryRealKey(t *testing.T) {
	ctx := context.Background()
	s := newStack(t)
	cn := canary.NewRegistered("echo")
	if _, err := s.svc.AddKey(ctx, AddKeyRequest{Name: "openai", Provider: "openai", Secret: fakeKey(cn)}); err != nil {
		t.Fatal(err)
	}
	tok, _, _ := s.svc.IssuePlaceholder(ctx, "openai", t.TempDir(), 0)
	var outs []canary.SurfaceOutput
	for _, p := range []string{"/openai/v1/echo-key", "/openai/v1/stream", "/openai/v1/error-key", "/openai/v1/redirect"} {
		req, _ := http.NewRequest(http.MethodGet, s.proxy.URL+p, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		hb, _ := json.Marshal(resp.Header)
		outs = append(outs, canary.SurfaceOutput{Surface: p, Text: string(b)}, canary.SurfaceOutput{Surface: p + " headers", Text: string(hb)})
	}
	if leaks := canary.ScanOutputs(outs, cn); len(leaks) > 0 {
		t.Fatalf("proxy response leaks: %v", leaks)
	}
}

func TestControlAPIAuthAndCSRF(t *testing.T) {
	s := newStack(t)
	base := s.ctlSrv.URL
	pre := s.ctl.prefix
	do := func(method, path string, hdr map[string]string, body string, jar http.CookieJar) (int, string, http.Header) {
		req, _ := http.NewRequest(method, base+path, strings.NewReader(body))
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode, string(b), resp.Header
	}
	bearer := map[string]string{"Authorization": "Bearer " + s.ctlTok}
	// No credentials at all.
	if code, _, _ := do("GET", "/api/keys", nil, "", nil); code != 401 {
		t.Fatalf("no token: %d", code)
	}
	if code, _, _ := do("GET", pre, nil, "", nil); code != 401 {
		t.Fatalf("dashboard without session: %d", code)
	}
	if code, _, _ := do("GET", "/", nil, "", nil); code != 404 {
		t.Fatalf("root path should not serve anything: %d", code)
	}
	// Wrong bearer token; bearer from a browser context (Origin) refused.
	if code, _, _ := do("GET", "/api/keys", map[string]string{"Authorization": "Bearer nope"}, "", nil); code != 401 {
		t.Fatalf("bad token: %d", code)
	}
	if code, _, _ := do("GET", "/api/keys", map[string]string{"Authorization": "Bearer " + s.ctlTok, "Origin": "https://evil.example.test"}, "", nil); code != 401 {
		t.Fatalf("bearer+origin: %d", code)
	}
	if code, _, _ := do("GET", "/api/keys", bearer, "", nil); code != 200 {
		t.Fatalf("good bearer: %d", code)
	}
	// Bearer is not accepted on the browser path and vice versa.
	if code, _, _ := do("GET", pre+"api/keys", bearer, "", nil); code != 401 {
		t.Fatalf("bearer on session path: %d", code)
	}
	// DNS rebinding Host header.
	req, _ := http.NewRequest("GET", base+"/api/keys", nil)
	req.Host = "evil.example.test"
	req.Header.Set("Authorization", "Bearer "+s.ctlTok)
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("rebinding host: %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Browser flow: one-time login link; cookie scoped to the random prefix.
	jar, _ := cookiejar.New(nil)
	u, _ := url.Parse(s.ctl.NewLoginURL())
	loginPath := u.RequestURI()
	code, _, hdr := do("GET", loginPath, nil, "", jar)
	if code != http.StatusSeeOther || hdr.Get("Location") != pre {
		t.Fatalf("login: %d -> %q", code, hdr.Get("Location"))
	}
	if sc := hdr.Get("Set-Cookie"); !strings.Contains(sc, "Path="+pre) || !strings.Contains(sc, "HttpOnly") || !strings.Contains(sc, "SameSite=Strict") {
		t.Fatalf("cookie not path-scoped/hardened: %q", sc)
	}
	rootURL, _ := url.Parse(base + "/")
	if len(jar.Cookies(rootURL)) != 0 {
		t.Fatal("session cookie would be sent outside the dashboard prefix (other localhost servers)")
	}
	if code, _, _ := do("GET", loginPath, nil, "", nil); code != 401 {
		t.Fatalf("login link reused: %d", code)
	}
	code, html, _ := do("GET", pre, nil, "", jar)
	if code != 200 || !strings.Contains(html, `name="1key-csrf"`) {
		t.Fatalf("dashboard: %d", code)
	}
	csrf := between(html, `name="1key-csrf" content="`, `"`)
	if len(csrf) != 64 {
		t.Fatalf("csrf token = %q", csrf)
	}
	if code, _, _ := do("GET", pre+"api/keys", nil, "", jar); code != 403 {
		t.Fatalf("session w/o csrf: %d", code)
	}
	if code, _, _ := do("POST", pre+"api/lock", map[string]string{csrfHeader: "x"}, "", jar); code != 403 {
		t.Fatalf("wrong csrf: %d", code)
	}
	if code, _, _ := do("POST", pre+"api/lock", map[string]string{csrfHeader: csrf, "Origin": "https://evil.example.test"}, "", jar); code != 403 {
		t.Fatalf("foreign origin: %d", code)
	}
	if s.svc.Locked() {
		t.Fatal("a refused request locked the service")
	}
	if code, body, _ := do("GET", pre+"api/keys", map[string]string{csrfHeader: csrf, "Origin": s.ctl.origin()}, "", jar); code != 403 {
		t.Fatalf("a page call that is not sealed: %d %s", code, body)
	}
	if code, _, _ := do("POST", pre+"api/dashboard-link", map[string]string{csrfHeader: csrf}, "", jar); code == 200 {
		t.Fatalf("browser minted a login link")
	}
	r2, _ := http.NewRequest("GET", base+pre, nil)
	hc := &http.Client{Jar: jar}
	resp2, _ := hc.Do(r2)
	resp2.Body.Close()
	if csp := resp2.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("CSP = %q", csp)
	}
	// The window's logo picture, font and icon are behind the same session as the rest of it.
	for name, ctype := range map[string]string{"font.woff2": "font/woff2", "icon.png": "image/png"} {
		if resp, err := hc.Get(base + pre + name); err != nil {
			t.Fatal(err)
		} else if resp.Body.Close(); resp.StatusCode != 200 || resp.Header.Get("Content-Type") != ctype {
			t.Fatalf("%s: %d %q", name, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		if code, _, _ := do("GET", pre+name, nil, "", nil); code != 401 {
			t.Fatalf("%s without a session: %d", name, code)
		}
	}
	// Logout ends the session.
	if code, _, _ := do("POST", pre+"api/logout", map[string]string{csrfHeader: csrf}, "", jar); code != 200 {
		t.Fatalf("logout: %d", code)
	}
	if code, _, _ := do("GET", pre+"api/keys", map[string]string{csrfHeader: csrf}, "", jar); code != 401 {
		t.Fatalf("session still valid after logout: %d", code)
	}
}

func between(s, a, b string) string {
	i := strings.Index(s, a)
	if i < 0 {
		return ""
	}
	s = s[i+len(a):]
	j := strings.Index(s, b)
	if j < 0 {
		return ""
	}
	return s[:j]
}

// TestUIAndAPINeverReturnKey: write-only keys — after adding via the API, no
// API response or dashboard asset contains the key.
func TestUIAndAPINeverReturnKey(t *testing.T) {
	s := newStack(t)
	cn := canary.NewRegistered("ui")
	cl := controlClient(t, s, testPass)
	ctx := context.Background()
	var added KeyInfo
	if err := cl.Do(ctx, "POST", "keys", addKeyBody{Name: "openai", Provider: "openai", Secret: "sk-" + cn.Value}, &added); err != nil {
		t.Fatal(err)
	}
	// Destructive actions need the passphrase.
	if err := cl.Do(ctx, "POST", "keys/openai/rotate", map[string]string{"secret": "sk-" + cn.Value + "x"}, nil); err == nil {
		t.Fatal("rotate without passphrase accepted")
	}
	if err := cl.Do(ctx, "POST", "keys/openai/remove", map[string]string{"passphrase": "wrong-passphrase"}, nil); err == nil {
		t.Fatal("remove with wrong passphrase accepted")
	}
	time.Sleep(600 * time.Millisecond) // passphrase throttle after a failure (N4)
	if err := cl.Do(ctx, "POST", "keys/openai/rotate", map[string]string{"secret": "sk-" + cn.Value + "x", "passphrase": testPass, "host": "api.openai.com"}, nil); err != nil {
		t.Fatal(err)
	}
	var outs []canary.SurfaceOutput
	for _, p := range []string{"status", "keys", "placeholders", "audit"} {
		var raw json.RawMessage
		if err := cl.Do(ctx, "GET", p, nil, &raw); err != nil {
			t.Fatal(err)
		}
		outs = append(outs, canary.SurfaceOutput{Surface: p, Text: string(raw)})
	}
	for _, f := range []string{"ui/index.html", "ui/app.js", "ui/app.css"} {
		b, _ := uiFS.ReadFile(f)
		outs = append(outs, canary.SurfaceOutput{Surface: f, Text: string(b)})
		// Offline UI: no external resources (CDN, fonts, analytics, remote scripts).
		// Example addresses inside empty fields are not resources.
		b = regexp.MustCompile(`placeholder="[^"]*"`).ReplaceAll(b, nil)
		for _, bad := range []string{"https://", "//cdn", "fonts.", "googleapis", "analytics", "@import", "src=\"http", "href=\"http"} {
			if strings.Contains(string(b), bad) {
				t.Errorf("%s references an external resource (%q)", f, bad)
			}
		}
	}
	// Bad requests echo nothing secret either.
	err := cl.Do(ctx, "POST", "keys", addKeyBody{Name: "openai", Provider: "openai", Secret: "sk-" + cn.Value}, nil)
	outs = append(outs, canary.SurfaceOutput{Surface: "dup-error", Text: err.Error()})
	if leaks := canary.ScanOutputs(outs, cn); len(leaks) > 0 {
		t.Fatalf("leaks: %v", leaks)
	}
}

func TestUseProjectPreservesEnvAndIsIdempotent(t *testing.T) {
	ctx := context.Background()
	svc, _ := newTestService(t)
	if _, err := svc.AddKey(ctx, AddKeyRequest{Name: "openai", Provider: "openai", Secret: []byte("sk-testtesttesttest0001")}); err != nil {
		t.Fatal(err)
	}
	proj := t.TempDir()
	envPath := filepath.Join(proj, ".env")
	_ = os.WriteFile(envPath, []byte("DATABASE_URL=postgres://x\nOPENAI_API_KEY=old\n"), 0o600)
	_ = os.WriteFile(filepath.Join(proj, ".gitignore"), []byte("node_modules"), 0o644)
	if _, err := svc.UseProject(ctx, proj, nil, 0, 4777); err != nil {
		t.Fatal(err)
	}
	r2, err := svc.UseProject(ctx, proj, []string{"openai"}, 0, 4777)
	if err != nil {
		t.Fatal(err)
	}
	if r2.GitignoreSet {
		t.Fatal(".gitignore rewritten on second use")
	}
	env := readEnv(t, envPath)
	if env["DATABASE_URL"] != "postgres://x" || env["OPENAI_BASE_URL"] != "http://127.0.0.1:4777/openai/v1" || !IsPlaceholderShape(env["OPENAI_API_KEY"]) {
		t.Fatalf("env = %v", env)
	}
	b, _ := os.ReadFile(envPath)
	if strings.Count(string(b), "OPENAI_API_KEY=") != 1 || strings.Count(string(b), envHeader) > 1 {
		t.Fatalf("duplicated lines:\n%s", b)
	}
	gi, _ := os.ReadFile(filepath.Join(proj, ".gitignore"))
	if string(gi) != "node_modules\n# 1Key: keep env files out of git\n.env\n" {
		t.Fatalf(".gitignore = %q", gi)
	}
	if _, err := svc.UseProject(ctx, filepath.Join(proj, "missing"), nil, 0, 4777); err != ErrBadProject {
		t.Fatalf("missing dir err = %v", err)
	}
}

func TestDoctorScanAndImport(t *testing.T) {
	ctx := context.Background()
	svc, _ := newTestService(t)
	proj := t.TempDir()
	openaiKey := "sk-proj-" + strings.Repeat("A1b2", 10)
	antKey := "sk-ant-api03-" + strings.Repeat("Zz9", 10)
	gemKey := "AIza" + strings.Repeat("x", 35)
	deepseek := "sk-" + strings.Repeat("d", 32) // looks like OpenAI, is not (review B2)
	dummy := "sk-your-key-here-xxxxxxxxxxxxxxxx"
	_ = os.WriteFile(filepath.Join(proj, ".env"), []byte("OPENAI_API_KEY="+openaiKey+"\nANTHROPIC_API_KEY="+antKey+"\nDEEPSEEK_API_KEY="+deepseek+"\nOTHER=1\n"), 0o600)
	_ = os.WriteFile(filepath.Join(proj, ".env.example"), []byte("OPENAI_API_KEY="+dummy+"\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(proj, "src"), 0o755)
	_ = os.WriteFile(filepath.Join(proj, "src", "config.py"), []byte("KEY = '"+gemKey+"'\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(proj, "node_modules", "x"), 0o755)
	_ = os.WriteFile(filepath.Join(proj, "node_modules", "x", "a.js"), []byte(openaiKey), 0o644)
	fs, err := ScanProject(proj)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 5 {
		t.Fatalf("findings = %+v", fs)
	}
	importableN := 0
	for _, f := range fs {
		b, _ := json.Marshal(f)
		for _, k := range []string{openaiKey, antKey, gemKey, deepseek, dummy} {
			if strings.Contains(string(b), k) {
				t.Fatal("finding contains the key")
			}
		}
		if f.Importable {
			importableN++
			if f.Var != "OPENAI_API_KEY" && f.Var != "ANTHROPIC_API_KEY" || f.File != ".env" {
				t.Fatalf("wrongly importable: %+v", f)
			}
		}
	}
	if importableN != 2 {
		t.Fatalf("importable = %d, want 2", importableN)
	}
	// Dry run changes nothing.
	plan, err := svc.ImportProjectKeys(ctx, proj, 4777, false)
	if err != nil || plan.Applied || len(plan.Plan) != 2 || len(plan.Imported) != 0 {
		t.Fatalf("dry run = %+v, %v", plan, err)
	}
	if b, _ := os.ReadFile(filepath.Join(proj, ".env")); !strings.Contains(string(b), openaiKey) {
		t.Fatal("dry run modified .env")
	}
	if ks, _ := svc.ListKeys(ctx); len(ks) != 0 {
		t.Fatal("dry run imported keys")
	}
	res, err := svc.ImportProjectKeys(ctx, proj, 4777, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Imported) != 2 || res.Skipped != 3 || !res.Applied {
		t.Fatalf("import = %+v", res)
	}
	env := readEnv(t, filepath.Join(proj, ".env"))
	if !IsPlaceholderShape(env["OPENAI_API_KEY"]) || !IsPlaceholderShape(env["ANTHROPIC_API_KEY"]) || env["OTHER"] != "1" || env["ANTHROPIC_BASE_URL"] == "" {
		t.Fatalf("env after import = %v", env)
	}
	if env["DEEPSEEK_API_KEY"] != deepseek {
		t.Fatal("look-alike key for another provider was rewritten")
	}
	if b, _ := os.ReadFile(filepath.Join(proj, ".env.example")); string(b) != "OPENAI_API_KEY="+dummy+"\n" {
		t.Fatal("template file was modified")
	}
	b, _ := os.ReadFile(filepath.Join(proj, ".env"))
	if strings.Contains(string(b), openaiKey) || strings.Contains(string(b), antKey) {
		t.Fatal("real key still in .env")
	}
	g, err := svc.Resolve(ctx, "openai", env["OPENAI_API_KEY"])
	if err != nil {
		t.Fatal(err)
	}
	var got string
	_ = g.Secret.Use(func(b []byte) error { got = string(b); return nil })
	if got != openaiKey {
		t.Fatal("imported key mismatch")
	}
}

func TestListenLoopbackRefusesNonLoopback(t *testing.T) {
	for _, a := range []string{"0.0.0.0:0", ":0", "[::]:0", "192.0.2.1:0", "example.com:0"} {
		if ln, err := ListenLoopback(a); err == nil {
			ln.Close()
			t.Fatalf("ListenLoopback(%q) succeeded", a)
		}
	}
	ln, err := ListenLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	exposed, err := ReachableFromNetwork(port)
	if err != nil {
		t.Fatal(err)
	}
	if len(exposed) != 0 {
		t.Fatalf("loopback listener reachable on %v", exposed)
	}
	if _, err := NewClient(RunInfo{ControlAddr: "192.0.2.1:80", ControlToken: "x"}); err == nil {
		t.Fatal("client accepted non-loopback control address")
	}
}

// Regression: a line longer than any scanner buffer, CRLF line
// endings and "export" prefixes must all survive writeEnvVars untouched.
func TestWriteEnvVarsPreservesLongLinesCRLFAndExport(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	long := "CERT=" + strings.Repeat("A", 2<<20)
	orig := "export OPENAI_API_KEY=old\r\n" + long + "\r\nDATABASE_URL=postgres://x\r\n"
	if err := os.WriteFile(path, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeEnvVars(path, map[string]string{"OPENAI_API_KEY": "1k_new", "OPENAI_BASE_URL": "http://127.0.0.1:4777/openai/v1"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	got := string(b)
	for _, want := range []string{"export OPENAI_API_KEY=1k_new\r\n", long + "\r\n", "DATABASE_URL=postgres://x\r\n", "OPENAI_BASE_URL=http://127.0.0.1:4777/openai/v1"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q (len %d)", want[:min(len(want), 40)], len(got))
		}
	}
	if strings.Contains(got, "=old") {
		t.Fatal("old value kept")
	}
}

// Review B10: if writing .env fails, the project's previous placeholder must
// still work.
func TestUseProjectKeepsOldPlaceholderWhenWriteFails(t *testing.T) {
	ctx := context.Background()
	svc, _ := newTestService(t)
	if _, err := svc.AddKey(ctx, AddKeyRequest{Name: "openai", Provider: "openai", Secret: []byte("sk-testtesttesttest0001")}); err != nil {
		t.Fatal(err)
	}
	proj := t.TempDir()
	if _, err := svc.UseProject(ctx, proj, nil, 0, 4777); err != nil {
		t.Fatal(err)
	}
	old := readEnv(t, filepath.Join(proj, ".env"))["OPENAI_API_KEY"]
	envPath := filepath.Join(proj, ".env")
	_ = os.Remove(envPath)
	_ = os.Mkdir(envPath, 0o755) // .env is now a directory: the write must fail
	if _, err := svc.UseProject(ctx, proj, nil, 0, 4777); err == nil {
		t.Fatal("use succeeded although .env could not be written")
	}
	g, err := svc.Resolve(ctx, "openai", old)
	if err != nil {
		t.Fatalf("old placeholder broken after failed use: %v", err)
	}
	g.Secret.Release()
	if _, _, err := svc.IssuePlaceholder(ctx, "openai", proj, MaxPlaceholderTTL+time.Hour); err == nil {
		t.Fatal("unbounded ttl accepted")
	}
}

// Review A6: Lock cuts an in-flight streaming call through the real stack.
func TestLockCancelsInFlightStream(t *testing.T) {
	ctx := context.Background()
	s := newStack(t)
	if _, err := s.svc.AddKey(ctx, AddKeyRequest{Name: "openai", Provider: "openai", Secret: []byte("sk-testtesttesttest0002")}); err != nil {
		t.Fatal(err)
	}
	tok, _, _ := s.svc.IssuePlaceholder(ctx, "openai", t.TempDir(), 0)
	req, _ := http.NewRequest(http.MethodGet, s.proxy.URL+"/openai/v1/slow", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 32)
	if _, err := resp.Body.Read(buf); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	s.svc.Lock()
	_, _ = io.Copy(io.Discard, resp.Body)
	if time.Since(start) > 5*time.Second {
		t.Fatal("lock did not stop the in-flight stream")
	}
}

// Round 2 N1: ttl_seconds overflow must be rejected, not wrap to "never".
func TestUseRejectsOverflowingTTL(t *testing.T) {
	s := newStack(t)
	cl := controlClient(t, s, testPass)
	err := cl.Do(context.Background(), "POST", "use", map[string]any{"project": t.TempDir(), "ttl_seconds": int64(1) << 55}, nil)
	if err == nil || !strings.Contains(err.Error(), "ttl_seconds") {
		t.Fatalf("overflowing ttl err = %v", err)
	}
}

// Round 2 B-N1/N2: lines inside multiline quoted values are not assignments;
// tab-separated export and indentation are preserved.
func TestWriteEnvVarsRespectsQuotesAndPrefixes(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	orig := "A=\"multi\nOPENAI_API_KEY=inside\"\nexport\tOPENAI_API_KEY=old\n  OPENAI_BASE_URL=x\nB='one\nOPENAI_BASE_URL=no'\n"
	_ = os.WriteFile(path, []byte(orig), 0o600)
	if err := writeEnvVars(path, map[string]string{"OPENAI_API_KEY": "1k_new", "OPENAI_BASE_URL": "http://b"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	want := "A=\"multi\nOPENAI_API_KEY=inside\"\nexport\tOPENAI_API_KEY=1k_new\n  OPENAI_BASE_URL=http://b\nB='one\nOPENAI_BASE_URL=no'\n"
	if string(b) != want {
		t.Fatalf("got:\n%q\nwant:\n%q", b, want)
	}
}

// Round 2 N6: import (doctor --fix --yes) requires the passphrase; N4:
// wrong passphrases are throttled.
func TestImportNeedsPassphraseAndGuessingIsThrottled(t *testing.T) {
	s := newStack(t)
	cl := controlClient(t, s, testPass)
	ctx := context.Background()
	proj := t.TempDir()
	real := "OPENAI_API_KEY=sk-proj-" + strings.Repeat("Q1w2", 10) + "\n"
	_ = os.WriteFile(filepath.Join(proj, ".env"), []byte(real), 0o600)
	if err := cl.Do(ctx, "POST", "import", map[string]any{"project": proj, "apply": true}, nil); err == nil {
		t.Fatal("import without passphrase accepted")
	}
	if err := cl.Do(ctx, "POST", "import", map[string]any{"project": proj, "apply": true, "passphrase": "wrong-guess-1"}, nil); err == nil {
		t.Fatal("import with wrong passphrase accepted")
	}
	// Immediately after a failure, even the right passphrase is refused.
	err := cl.Do(ctx, "POST", "import", map[string]any{"project": proj, "apply": true, "passphrase": testPass}, nil)
	if err == nil || !strings.Contains(err.Error(), "too many") {
		t.Fatalf("throttle not applied: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(proj, ".env")); string(b) != real {
		t.Fatal(".env changed by refused import")
	}
	time.Sleep(600 * time.Millisecond)
	if err := cl.Do(ctx, "POST", "import", map[string]any{"project": proj, "apply": true, "passphrase": testPass}, nil); err != nil {
		t.Fatalf("import after wait: %v", err)
	}
}

// Round 2 N5: init never deletes key items from an earlier install.
func TestInitRefusesLeftoverKeyItems(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "keys"), 0o700)
	item := filepath.Join(dir, "keys", "vault-kek-v1.json")
	_ = os.WriteFile(item, []byte("precious"), 0o600)
	if err := Init(context.Background(), dir, []byte(testPass)); err == nil {
		t.Fatal("init ran over leftover key items")
	}
	if b, _ := os.ReadFile(item); string(b) != "precious" {
		t.Fatal("leftover key item was touched")
	}
}

// Round 2 N3: if a file can't be rewritten, nothing is imported, so a retry
// does not create duplicate keys.
func TestImportRollsBackWhenWriteFails(t *testing.T) {
	ctx := context.Background()
	svc, _ := newTestService(t)
	proj := t.TempDir()
	key := "sk-proj-" + strings.Repeat("R5t6", 10)
	envPath := filepath.Join(proj, ".env")
	_ = os.WriteFile(envPath, []byte("OPENAI_API_KEY="+key+"\n"), 0o600)
	// Make the rewrite fail: the temp file can't be created in a read-only
	// dir on Unix; on Windows, hold the target open without share-delete.
	unlock := makeUnwritable(t, proj, envPath)
	if _, err := svc.ImportProjectKeys(ctx, proj, 4777, true); err == nil {
		unlock()
		t.Skip("could not make the file unwritable on this platform")
	}
	unlock()
	if ks, _ := svc.ListKeys(ctx); len(ks) != 0 {
		t.Fatalf("keys left after failed import: %+v", ks)
	}
	res, err := svc.ImportProjectKeys(ctx, proj, 4777, true)
	if err != nil || len(res.Imported) != 1 || res.Imported[0] != "openai" {
		t.Fatalf("retry = %+v, %v (want a single key named openai)", res, err)
	}
}

// Round 3 F1: the wait grows with consecutive failures and resets on success.
func TestPassphraseThrottleBackoff(t *testing.T) {
	s := newStack(t)
	ctx := context.Background()
	wrong := func() error { return ErrWrongPassphrase }
	base := time.Now()
	s.ctl.now = func() time.Time { return base }
	_ = s.ctl.throttled(ctx, s.svc, wrong)
	first := s.ctl.passBlocked.Sub(base)
	base = s.ctl.passBlocked
	_ = s.ctl.throttled(ctx, s.svc, wrong)
	second := s.ctl.passBlocked.Sub(base)
	if second != 2*first {
		t.Fatalf("backoff did not double: %v then %v", first, second)
	}
	base = s.ctl.passBlocked
	if err := s.ctl.throttled(ctx, s.svc, func() error { return nil }); err != nil || s.ctl.passFails != 0 {
		t.Fatalf("success did not reset throttle: %v fails=%d", err, s.ctl.passFails)
	}
}

// Round 3 B-1: replacing a multi-line value removes ALL its lines (no
// orphaned remainder of the old value, which may be secret).
func TestWriteEnvVarsReplacesWholeMultilineValue(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	orig := "A=1\nGCP_JSON=\"{\n  \\\"k\\\": \\\"SECRETPART\\\"\n}\"\nB=2\n"
	_ = os.WriteFile(path, []byte(orig), 0o600)
	if err := writeEnvVars(path, map[string]string{"GCP_JSON": "1k_x"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if string(b) != "A=1\nGCP_JSON=1k_x\nB=2\n" {
		t.Fatalf("got %q", b)
	}
}

// End to end through the real service: a Basic-auth custom key (Kaggle-style).
func TestEndToEndCustomAuthStyles(t *testing.T) {
	ctx := context.Background()
	s := newStack(t)
	if _, err := s.svc.AddKey(ctx, AddKeyRequest{Name: "kaggle", Provider: "custom", Host: "api.example.test", Auth: "basic", Secret: []byte("alice:realkaggle123")}); err != nil {
		t.Fatal(err)
	}
	proj := t.TempDir()
	if _, err := s.svc.UseProject(ctx, proj, []string{"kaggle"}, 0, s.port); err != nil {
		t.Fatal(err)
	}
	env := readEnv(t, filepath.Join(proj, ".env"))
	ph, base := env["ONEKEY_KAGGLE_API_KEY"], env["ONEKEY_KAGGLE_BASE_URL"]
	req, _ := http.NewRequest(http.MethodGet, base+"/api/v1/datasets/list", nil)
	req.SetBasicAuth("alice", ph)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if u, p, ok := (&http.Request{Header: s.up.Last().Header}).BasicAuth(); !ok || u != "alice" || p != "realkaggle123" {
		t.Fatalf("upstream basic = %q/%q", u, p)
	}
}
