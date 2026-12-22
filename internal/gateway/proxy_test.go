package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"1api.local/core/internal/mockupstream"
)

const (
	testPH     = "1k_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testSecret = "sk-REALKEY-CANARY-not-real-7f3a9c"
)

type fakeSecret struct {
	mu       sync.Mutex
	b        []byte
	released bool
}

func (f *fakeSecret) Use(fn func([]byte) error) error {
	f.mu.Lock()
	if f.released {
		f.mu.Unlock()
		return ErrUnavailable
	}
	b := f.b
	f.released = true
	f.mu.Unlock()
	defer func() {
		for i := range b {
			b[i] = 0
		}
	}()
	return fn(b)
}
func (f *fakeSecret) Release() { f.mu.Lock(); f.released = true; f.mu.Unlock() }

type fakeResolver struct {
	mu      sync.Mutex
	grants  map[string]Grant // placeholder -> grant template (route = KeyName)
	cancel  chan struct{}
	secret  string // overrides testSecret when set
	err     error
	records []CallRecord
	calls   int
}

func (f *fakeResolver) Resolve(_ context.Context, route, ph string) (*Grant, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	g, ok := f.grants[ph]
	if !ok {
		return nil, ErrUnknownPlaceholder
	}
	if route != g.KeyName {
		return nil, ErrWrongRoute
	}
	sec := testSecret
	if f.secret != "" {
		sec = f.secret
	}
	g.Secret = &fakeSecret{b: []byte(sec)}
	g.Cancel = f.cancel
	return &g, nil
}

func (f *fakeResolver) Record(_ context.Context, r CallRecord) {
	f.mu.Lock()
	f.records = append(f.records, r)
	f.mu.Unlock()
}

func (f *fakeResolver) last() CallRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.records) == 0 {
		return CallRecord{}
	}
	return f.records[len(f.records)-1]
}

func (f *fakeResolver) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.records)
}

type env struct {
	up    *mockupstream.Server
	res   *fakeResolver
	proxy *httptest.Server
}

func newEnv(t *testing.T, host, auth string) *env {
	t.Helper()
	up, err := mockupstream.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(up.Close)
	res := &fakeResolver{grants: map[string]Grant{testPH: {KeyName: "prov", Project: "/p", UpstreamHost: host, AuthStyle: auth}}}
	p, err := NewProxy(ProxyOptions{Resolver: res, RootCAs: up.Pool, DialOverride: up.DialOverride})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return &env{up: up, res: res, proxy: srv}
}

func (e *env) do(t *testing.T, method, path string, hdr map[string]string, body string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(method, e.proxy.URL+path, strings.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func assertNoSecret(t *testing.T, where string, s string) {
	t.Helper()
	if strings.Contains(s, testSecret) {
		t.Fatalf("real key leaked into %s: %q", where, s)
	}
}

func TestProxyProviderModesSwapKeyIntoCorrectHeader(t *testing.T) {
	cases := []struct {
		name, host, auth, path string
		hdr                    map[string]string
		wantHdr                string
	}{
		{"openai", "api.openai.com", AuthBearer, "/prov/v1/chat/completions", map[string]string{"Authorization": "Bearer " + testPH}, "Authorization"},
		{"anthropic", "api.anthropic.com", AuthXAPIKey, "/prov/v1/messages", map[string]string{"x-api-key": testPH, "anthropic-version": "2023-06-01"}, "X-Api-Key"},
		{"gemini-header", "generativelanguage.googleapis.com", AuthXGoogAPIKey, "/prov/v1beta/models/x:generateContent", map[string]string{"x-goog-api-key": testPH}, "X-Goog-Api-Key"},
		{"gemini-query", "generativelanguage.googleapis.com", AuthXGoogAPIKey, "/prov/v1beta/models/x:generateContent?key=" + testPH + "&alt=sse", nil, "X-Goog-Api-Key"},
		{"openrouter", "openrouter.ai", AuthBearer, "/prov/api/v1/chat/completions", map[string]string{"Authorization": "Bearer " + testPH}, "Authorization"},
		{"custom", "api.example.test", AuthXAPIKey, "/prov/anything", map[string]string{"x-api-key": testPH}, "X-Api-Key"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, tc.host, tc.auth)
			resp, body := e.do(t, http.MethodPost, tc.path, tc.hdr, `{"model":"x"}`)
			if resp.StatusCode != 200 {
				t.Fatalf("status %d body %s", resp.StatusCode, body)
			}
			got := e.up.Last()
			if got.Host != tc.host {
				t.Fatalf("upstream Host = %q, want %q", got.Host, tc.host)
			}
			if !strings.Contains(got.Header.Get(tc.wantHdr), testSecret) {
				t.Fatalf("real key not in %s: %v", tc.wantHdr, got.Header)
			}
			// The placeholder and other auth slots never reach the upstream.
			for k, vs := range got.Header {
				for _, v := range vs {
					if strings.Contains(v, PlaceholderPrefix) {
						t.Fatalf("placeholder forwarded in %s", k)
					}
				}
			}
			if strings.Contains(got.Query, "key=") || strings.Contains(got.Query, PlaceholderPrefix) {
				t.Fatalf("key query param forwarded: %q", got.Query)
			}
			if got.Body != `{"model":"x"}` {
				t.Fatalf("body = %q", got.Body)
			}
			r := e.res.last()
			if r.Outcome != "allowed" || r.Status != 200 || r.BytesIn != int64(len(`{"model":"x"}`)) || r.BytesOut == 0 {
				t.Fatalf("record = %+v", r)
			}
			assertNoSecret(t, "response", body)
		})
	}
}

func TestProxyScrubsKeyFromResponses(t *testing.T) {
	e := newEnv(t, "api.openai.com", AuthBearer)
	h := map[string]string{"Authorization": "Bearer " + testPH}
	for _, path := range []string{"/prov/v1/echo-key", "/prov/v1/stream", "/prov/v1/error-key"} {
		resp, body := e.do(t, http.MethodGet, path, h, "")
		assertNoSecret(t, path+" body", body)
		for k, vs := range resp.Header {
			for _, v := range vs {
				assertNoSecret(t, path+" header "+k, v)
			}
		}
		if !strings.Contains(body, ScrubMarker) {
			t.Fatalf("%s: expected scrub marker in %q", path, body)
		}
	}
}

func TestProxyRefusals(t *testing.T) {
	good := map[string]string{"Authorization": "Bearer " + testPH}
	cases := []struct {
		name   string
		path   string
		hdr    map[string]string
		host   string
		status int
		code   string
	}{
		{"dns-rebinding host", "/prov/v1/x", good, "evil.example.test", 421, "bad_host"},
		{"lan ip host", "/prov/v1/x", good, "192.168.1.5:80", 421, "bad_host"},
		{"browser origin", "/prov/v1/x", map[string]string{"Authorization": "Bearer " + testPH, "Origin": "https://evil.example.test"}, "", 403, "browser_origin"},
		{"same-site browser (no Origin)", "/prov/v1/x", map[string]string{"Authorization": "Bearer " + testPH, "Sec-Fetch-Site": "same-site"}, "", 403, "browser_origin"},
		{"browser navigation", "/prov/v1/x", map[string]string{"Authorization": "Bearer " + testPH, "Sec-Fetch-Mode": "navigate"}, "", 403, "browser_origin"},
		{"no placeholder", "/prov/v1/x", nil, "", 401, "missing_placeholder"},
		{"real-looking key", "/prov/v1/x", map[string]string{"Authorization": "Bearer sk-abc"}, "", 401, "missing_placeholder"},
		{"two different placeholders", "/prov/v1/x", map[string]string{"Authorization": "Bearer " + testPH, "x-api-key": "1k_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}, "", 400, "ambiguous_placeholder"},
		{"non-bearer auth scheme", "/prov/v1/x", map[string]string{"Authorization": "Basic " + testPH}, "", 400, "ambiguous_placeholder"},
		{"unknown placeholder", "/prov/v1/x", map[string]string{"Authorization": "Bearer 1k_cccccccccccccccccccccccccccccccccccccccccccccccc"}, "", 401, "unknown_placeholder"},
		{"wrong route", "/other/v1/x", good, "", 401, "unknown_placeholder"},
		{"dot-dot mixed encoding 1", "/prov/.%2e/x", good, "", 400, "bad_path"},
		{"dot-dot mixed encoding 2", "/prov/%2e./x", good, "", 400, "bad_path"},
		{"single dot segment", "/prov/./x", good, "", 400, "bad_path"},
		{"gzip despite identity", "/prov/v1/gzip-echo-key", good, "", 502, "upstream_encoding"},
		{"no route", "/", good, "", 404, "no_route"},
		{"traversal", "/prov/../x", good, "", 400, "bad_path"},
		{"encoded traversal", "/prov/%2e%2e/x", good, "", 400, "bad_path"},
		{"smuggled header", "/prov/v1/x", map[string]string{"Authorization": "Bearer " + testPH, "X-Forward-Key": testPH}, "", 400, "placeholder_smuggling"},
		{"smuggled query", "/prov/v1/x?next=" + testPH, good, "", 400, "placeholder_smuggling"},
		{"smuggled path", "/prov/v1/" + testPH, good, "", 400, "placeholder_smuggling"},
		{"upgrade", "/prov/v1/x", map[string]string{"Authorization": "Bearer " + testPH, "Upgrade": "websocket", "Connection": "Upgrade"}, "", 400, "unsupported"},
		{"upstream redirect", "/prov/v1/redirect", good, "", 502, "upstream_redirect"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, "api.openai.com", AuthBearer)
			req, _ := http.NewRequest(http.MethodGet, e.proxy.URL+tc.path, nil)
			if strings.Contains(tc.path, "..") || strings.Contains(tc.path, "/./") {
				req.URL.Opaque = tc.path // keep the dot segments unnormalized
			}
			for k, v := range tc.hdr {
				req.Header.Set(k, v)
			}
			if tc.host != "" {
				req.Host = tc.host
			}
			resp, err := http.DefaultTransport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != tc.status {
				t.Fatalf("status = %d, want %d (%s)", resp.StatusCode, tc.status, b)
			}
			var eb struct {
				Error struct{ Code, Message string }
			}
			_ = json.Unmarshal(b, &eb)
			if eb.Error.Code != tc.code || eb.Error.Message == "" {
				t.Fatalf("error = %+v, want code %s", eb.Error, tc.code)
			}
			assertNoSecret(t, "error body", string(b))
			if bytes.Contains(b, []byte(testPH)) {
				t.Fatal("error echoes the placeholder")
			}
			for _, r := range e.up.Requests() {
				// Only refusals decided on the upstream's answer may reach it.
				if !strings.HasSuffix(r.Path, "/redirect") && !strings.HasSuffix(r.Path, "/gzip-echo-key") {
					t.Fatalf("refused request reached upstream: %+v", r.Path)
				}
			}
			// Signed audit rows only for calls whose placeholder resolved to a
			// key; everything else is counted in memory.
			// Wrong-slot placeholders are detected after resolving (they carry a
			// real placeholder, so auditing them cannot flood the log).
			resolved := tc.code == "upstream_redirect" || tc.code == "upstream_encoding" ||
				tc.name == "smuggled header" || tc.name == "smuggled query"
			if resolved {
				if rec := e.res.last(); rec.Outcome != "denied" || rec.Reason != tc.code {
					t.Fatalf("record = %+v", rec)
				} else if sent := len(e.up.Requests()) > 0; sent != (rec.Host != "") {
					t.Fatalf("something was sent: %v, but the record says %q", sent, rec.Host)
				}
			} else {
				if n := e.res.count(); n != 0 {
					t.Fatalf("pre-resolve refusal wrote %d audit record(s)", n)
				}
				p := e.proxy.Config.Handler.(*Proxy)
				p.cmu.Lock()
				n := p.refusals[tc.code]
				p.cmu.Unlock()
				if n != 1 {
					t.Fatalf("refusal counter for %s = %d", tc.code, n)
				}
			}
		})
	}
}

func TestProxyResolverStates(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{ErrLocked, 423, "locked"}, {ErrRevoked, 403, "revoked"}, {ErrExpired, 401, "expired"}, {ErrUnavailable, 503, "unavailable"},
	} {
		e := newEnv(t, "api.openai.com", AuthBearer)
		e.res.err = tc.err
		resp, body := e.do(t, http.MethodGet, "/prov/v1/x", map[string]string{"Authorization": "Bearer " + testPH}, "")
		if resp.StatusCode != tc.status || !strings.Contains(body, tc.code) {
			t.Fatalf("%v: status %d body %s", tc.err, resp.StatusCode, body)
		}
		if len(e.up.Requests()) != 0 {
			t.Fatal("request forwarded despite resolver refusal")
		}
	}
}

// TestProxyRefusesUntrustedUpstreamCert: without the mock CA trusted, TLS
// verification fails and the key goes nowhere.
func TestProxyRefusesUntrustedUpstreamCert(t *testing.T) {
	up, err := mockupstream.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	res := &fakeResolver{grants: map[string]Grant{testPH: {KeyName: "prov", UpstreamHost: "api.openai.com", AuthStyle: AuthBearer}}}
	// No RootCAs: the mock's self-signed CA is not trusted, so TLS must fail.
	p, _ := NewProxy(ProxyOptions{Resolver: res, DialOverride: up.DialOverride})
	srv := httptest.NewServer(p)
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/prov/v1/x", nil)
	req.Header.Set("Authorization", "Bearer "+testPH)
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 502 {
		t.Fatalf("status = %d (%s), want 502", resp.StatusCode, b)
	}
	if rec := res.last(); rec.Host != "api.openai.com" { // it was tried
		t.Fatalf("record = %+v", rec)
	}
	if len(up.Requests()) != 0 {
		t.Fatal("request reached an upstream with an untrusted certificate")
	}
}

func TestDialerOnlyReachesAllowedHost(t *testing.T) {
	tr := newUpstreamTransport(nil, nil, 0).(*http.Transport)
	ctx := withAllowedHost(context.Background(), "api.openai.com")
	for _, addr := range []string{"evil.example.test:443", "api.openai.com:80", "127.0.0.1:443"} {
		if _, err := tr.DialContext(ctx, "tcp", addr); err != errDialRefused {
			t.Fatalf("dial %s err = %v, want refused", addr, err)
		}
	}
	if _, err := tr.DialContext(context.Background(), "tcp", "api.openai.com:443"); err != errDialRefused {
		t.Fatal("dial without an allowed host was not refused")
	}
	if tr.Proxy != nil {
		t.Fatal("transport honours environment proxies")
	}
}

func TestIsLoopbackHostHeader(t *testing.T) {
	for h, want := range map[string]bool{
		"127.0.0.1:4777": true, "localhost:4777": true, "[::1]:4777": true, "127.0.0.2:4777": true,
		"127.0.0.1:1": false, "evil.test:4777": false, "0.0.0.0:4777": false, "127.0.0.1": false, "": false,
	} {
		if got := IsLoopbackHostHeader(h, 4777); got != want {
			t.Errorf("%q = %v, want %v", h, got, want)
		}
	}
}

func TestScrubWriterAcrossChunks(t *testing.T) {
	secret := []byte("SECRETKEY")
	for split := 0; split <= len(secret); split++ {
		var out bytes.Buffer
		sw := newScrubWriter(&out, secret)
		input := []byte("aaSECRETKEYbbSECRETKEY")
		_, _ = sw.Write(input[:2+split])
		_ = sw.flushSafe()
		_, _ = sw.Write(input[2+split:])
		_ = sw.flushSafe()
		_ = sw.Close()
		if bytes.Contains(out.Bytes(), secret) || out.String() != "aa"+ScrubMarker+"bb"+ScrubMarker {
			t.Fatalf("split %d: %q", split, out.String())
		}
	}
}

func TestProxyPassesThroughNotModifiedAndDotsInNames(t *testing.T) {
	e := newEnv(t, "api.openai.com", AuthBearer)
	h := map[string]string{"Authorization": "Bearer " + testPH}
	if resp, _ := e.do(t, http.MethodGet, "/prov/v1/not-modified", h, ""); resp.StatusCode != http.StatusNotModified {
		t.Fatalf("304 status = %d", resp.StatusCode)
	}
	if resp, body := e.do(t, http.MethodGet, "/prov/v1/files/a..b.json", h, ""); resp.StatusCode != 200 {
		t.Fatalf("a..b path refused: %d %s", resp.StatusCode, body)
	}
}

// TestProxyWrongPortHostRefused: with the real port configured, a loopback
// Host naming another port is refused (rebinding via another local port).
func TestProxyWrongPortHostRefused(t *testing.T) {
	res := &fakeResolver{grants: map[string]Grant{testPH: {KeyName: "prov", UpstreamHost: "api.openai.com", AuthStyle: AuthBearer}}}
	p, _ := NewProxy(ProxyOptions{Resolver: res, Port: 4777})
	for host, want := range map[string]int{"127.0.0.1:1": 421, "localhost:80": 421} {
		req := httptest.NewRequest(http.MethodGet, "http://"+host+"/prov/v1/x", nil)
		req.Host = host
		req.Header.Set("Authorization", "Bearer "+testPH)
		w := httptest.NewRecorder()
		p.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("Host %s: %d", host, w.Code)
		}
	}
}

// TestProxyCancelStopsInFlightStream: closing the grant's Cancel channel
// (lock/revoke) ends a streaming call promptly.
func TestProxyCancelStopsInFlightStream(t *testing.T) {
	e := newEnv(t, "api.openai.com", AuthBearer)
	e.res.cancel = make(chan struct{})
	req, _ := http.NewRequest(http.MethodGet, e.proxy.URL+"/prov/v1/slow", nil)
	req.Header.Set("Authorization", "Bearer "+testPH)
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 64)
	if _, err := resp.Body.Read(buf); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	close(e.res.cancel)
	_, _ = io.Copy(io.Discard, resp.Body)
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("stream not cut after cancel (%v)", d)
	}
}

func TestUpstreamTransportIsHTTP1Only(t *testing.T) {
	tr := newUpstreamTransport(nil, nil, 0).(*http.Transport)
	if tr.ForceAttemptHTTP2 || tr.TLSNextProto == nil {
		t.Fatal("HTTP/2 may be negotiated (HPACK would retain the auth header after lock)")
	}
}

func TestProxyStripsConnectionNamedHeaders(t *testing.T) {
	e := newEnv(t, "api.openai.com", AuthBearer)
	e.do(t, http.MethodGet, "/prov/v1/x", map[string]string{"Authorization": "Bearer " + testPH, "Connection": "X-Hop", "X-Hop": "v", "X-Keep": "k"}, "")
	h := e.up.Last().Header
	if h.Get("X-Hop") != "" || h.Get("X-Keep") != "k" {
		t.Fatalf("hop header handling wrong: %v", h)
	}
}

func TestProxyStripsUpstreamConnectionNamedHeaders(t *testing.T) {
	e := newEnv(t, "api.openai.com", AuthBearer)
	resp, _ := e.do(t, http.MethodGet, "/prov/v1/conn-hop", map[string]string{"Authorization": "Bearer " + testPH}, "")
	if resp.Header.Get("X-Hop-Resp") != "" || resp.Header.Get("X-Keep-Resp") != "k" {
		t.Fatalf("response hop headers wrong: %v", resp.Header)
	}
	if resp.Header.Get("Set-Cookie") != "" || resp.Header.Get("Alt-Svc") != "" {
		t.Fatalf("cookies or other addresses passed on: %v", resp.Header)
	}
}

// New auth styles: basic, header:<Name>, query:<name>. The real key lands in
// exactly the configured slot and every placeholder slot is removed.
func TestProxyCustomAuthStyles(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	cases := []struct {
		name, style string
		hdr         map[string]string
		query       string
		check       func(t *testing.T, r mockupstream.Request)
	}{
		{"basic from user:placeholder", AuthBasic, map[string]string{"Authorization": "Basic " + b64("alice:"+testPH)}, "", func(t *testing.T, r mockupstream.Request) {
			if r.Header.Get("Authorization") != "Basic "+b64(testSecret) {
				t.Fatalf("auth = %q", r.Header.Get("Authorization"))
			}
		}},
		{"basic from bare placeholder", AuthBasic, map[string]string{"Authorization": "Basic " + b64(testPH)}, "", func(t *testing.T, r mockupstream.Request) {
			if r.Header.Get("Authorization") != "Basic "+b64(testSecret) {
				t.Fatalf("auth = %q", r.Header.Get("Authorization"))
			}
		}},
		{"custom header", "header:X-Api-Token", map[string]string{"X-Api-Token": testPH}, "", func(t *testing.T, r mockupstream.Request) {
			if r.Header.Get("X-Api-Token") != testSecret || r.Header.Get("Authorization") != "" {
				t.Fatalf("headers = %v", r.Header)
			}
		}},
		{"query param", "query:api_key", nil, "?api_key=" + testPH + "&q=1", func(t *testing.T, r mockupstream.Request) {
			if !strings.Contains(r.Query, "api_key="+testSecret) || !strings.Contains(r.Query, "q=1") || strings.Contains(r.Query, PlaceholderPrefix) {
				t.Fatalf("query = %q", r.Query)
			}
		}},
		{"bearer in, custom header out", "header:X-Api-Token", map[string]string{"Authorization": "Bearer " + testPH}, "", func(t *testing.T, r mockupstream.Request) {
			if r.Header.Get("X-Api-Token") != testSecret || r.Header.Get("Authorization") != "" {
				t.Fatalf("headers = %v", r.Header)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, "api.example.test", tc.style)
			resp, body := e.do(t, http.MethodGet, "/prov/v1/x"+tc.query, tc.hdr, "")
			if resp.StatusCode != 200 {
				t.Fatalf("status %d %s", resp.StatusCode, body)
			}
			r := e.up.Last()
			for k, vs := range r.Header {
				for _, v := range vs {
					if strings.Contains(v, PlaceholderPrefix) {
						t.Fatalf("placeholder forwarded in %s", k)
					}
				}
			}
			tc.check(t, r)
		})
	}
	// Echoed key is scrubbed for basic/custom styles too.
	e := newEnv(t, "api.example.test", "header:X-Api-Token")
	_, body := e.do(t, http.MethodGet, "/prov/v1/error-key", map[string]string{"X-Api-Token": testPH}, "")
	assertNoSecret(t, "custom header error echo", body)
}

func TestProxyCustomSlotIsNotAcceptedForOtherKeys(t *testing.T) {
	// A bearer-style key must not accept its placeholder from an arbitrary
	// header (that is smuggling), but does accept the standard slots.
	e := newEnv(t, "api.openai.com", AuthBearer)
	resp, body := e.do(t, http.MethodGet, "/prov/v1/x", map[string]string{"X-Api-Token": testPH}, "")
	if resp.StatusCode != 400 || !strings.Contains(body, "placeholder_smuggling") {
		t.Fatalf("status %d %s", resp.StatusCode, body)
	}
	if len(e.up.Requests()) != 0 {
		t.Fatal("forwarded despite wrong slot")
	}
}

func TestParseAuthStyle(t *testing.T) {
	good := map[string]string{"bearer": "bearer", "basic": "basic", "x-api-key": "header:X-Api-Key", "x-goog-api-key": "header:X-Goog-Api-Key",
		"header:x-api-token": "header:X-Api-Token", "query:api_key": "query:api_key"}
	for in, want := range good {
		got, err := ParseAuthStyle(in)
		if err != nil || got.String() != want {
			t.Errorf("%q -> %v, %v (want %s)", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "token", "header:", "header:Host", "header:cookie", "header:Content-Length", "header:Sec-Fetch-Site",
		"header:X-Forwarded-For", "header:Authorization", "header:a b", "header:a:b", "query:", "query:a&b", "query:" + strings.Repeat("a", 65), "cookie:x"} {
		if _, err := ParseAuthStyle(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// Review (key types): for basic/header/query keys, every form an upstream
// could echo (password alone, base64 credential, percent-encoded query key)
// is scrubbed from the response.
func TestProxyScrubsEncodedFormsForCustomStyles(t *testing.T) {
	const secretWithSpecials = "u5er:p@ss+w/rd=SECRET-k3y"
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	for _, tc := range []struct {
		style string
		hdr   map[string]string
		query string
	}{
		{AuthBasic, map[string]string{"Authorization": "Basic " + b64("u:"+testPH)}, ""},
		{"header:X-Api-Token", map[string]string{"X-Api-Token": testPH}, ""},
		{"query:api_key", nil, "?api_key=" + testPH},
	} {
		t.Run(tc.style, func(t *testing.T) {
			up, err := mockupstream.Start()
			if err != nil {
				t.Fatal(err)
			}
			defer up.Close()
			res := &fakeResolver{grants: map[string]Grant{testPH: {KeyName: "prov", UpstreamHost: "api.example.test", AuthStyle: tc.style}}, secret: secretWithSpecials}
			p, _ := NewProxy(ProxyOptions{Resolver: res, RootCAs: up.Pool, DialOverride: up.DialOverride})
			srv := httptest.NewServer(p)
			defer srv.Close()
			req, _ := http.NewRequest(http.MethodGet, srv.URL+"/prov/v1/echo-forms"+tc.query, nil)
			for k, v := range tc.hdr {
				req.Header.Set(k, v)
			}
			resp, err := http.DefaultTransport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			body := string(b)
			for _, form := range []string{secretWithSpecials, "p@ss+w/rd=SECRET-k3y", b64(secretWithSpecials),
				base64.RawStdEncoding.EncodeToString([]byte(secretWithSpecials)), base64.URLEncoding.EncodeToString([]byte(secretWithSpecials)),
				url.QueryEscape(secretWithSpecials), strings.ToLower(url.QueryEscape(secretWithSpecials)), "SECRET-k3y"} {
				if strings.Contains(body, form) {
					t.Fatalf("echoed form %q leaked:\n%s", form, body)
				}
			}
		})
	}
}

// A key with characters that JSON or HTML write differently is removed in
// those forms too.
func TestScrubJSONAndHTMLForms(t *testing.T) {
	secret := "abc\"def&ghi<jkl>mno/pq\\r'st"
	std, _ := json.Marshal(secret)
	var plain bytes.Buffer
	e := json.NewEncoder(&plain)
	e.SetEscapeHTML(false)
	_ = e.Encode(secret)
	forms := map[string]string{"json": string(std), "json, no html": plain.String(), "slash": strings.ReplaceAll(string(std), "/", `\/`), "plain with slash": strings.ReplaceAll(plain.String(), "/", `\/`),
		"upper case": strings.NewReplacer(`\u003c`, `\u003C`, `\u003e`, `\u003E`).Replace(string(std)), "html": html.EscapeString(secret)}
	for name, form := range forms {
		for _, slot := range []string{"bearer", "basic"} {
			in := secret
			if slot == "basic" {
				in = "me:" + secret
			}
			var out bytes.Buffer
			w := newMultiScrubWriter(&out, scrubNeedles([]byte(in), AuthSlot{Kind: slot}))
			_, _ = io.WriteString(w, `{"x":`+form+`}`)
			_ = w.Close()
			if strings.Contains(out.String(), "ghi") || strings.Contains(out.String(), "abc") || !strings.HasPrefix(out.String(), `{"x":`) {
				t.Errorf("%s, %s: %s", name, slot, out.String())
			}
		}
	}
}

func TestProxyBasicEdgeCases(t *testing.T) {
	e := newEnv(t, "api.example.test", AuthBasic)
	// Undecodable Basic credentials are refused, not ignored.
	if resp, body := e.do(t, http.MethodGet, "/prov/v1/x", map[string]string{"Authorization": "Basic !!!not-base64", "X-Api-Key": testPH}, ""); resp.StatusCode != 400 {
		t.Fatalf("undecodable basic: %d %s", resp.StatusCode, body)
	}
	// Unpadded URL-safe Basic is decoded and checked.
	raw := base64.RawURLEncoding.EncodeToString([]byte("u:" + testPH))
	if resp, body := e.do(t, http.MethodGet, "/prov/v1/x", map[string]string{"Authorization": "Basic " + raw}, ""); resp.StatusCode != 200 {
		t.Fatalf("raw-url basic: %d %s", resp.StatusCode, body)
	}
	// A placeholder followed by ':' is not a placeholder.
	if isPlaceholderValue(testPH + ":") {
		t.Fatal("placeholder with ':' accepted")
	}
}

func TestProxyQueryStyleDropsCaseVariants(t *testing.T) {
	e := newEnv(t, "api.example.test", "query:api_key")
	e.do(t, http.MethodGet, "/prov/v1/x?api_key="+testPH+"&API_KEY=attacker&Api_Key=x2", nil, "")
	q := e.up.Last().Query
	if strings.Contains(q, "attacker") || strings.Contains(q, "x2") || !strings.Contains(q, "api_key="+testSecret) {
		t.Fatalf("query = %q", q)
	}
}

func TestParseAuthStyleRefusesRiskyHeaders(t *testing.T) {
	for _, h := range []string{"X-Envoy-Original-Path", "X-Amz-Security-Token", "X-Goog-User-Project", "X-Cluster-Client-Ip", "X-Csrf-Token", "User-Agent", "Via", "Expect", "Range", "Max-Forwards", "Content-Md5", "Content-Disposition", "If-Match",
		"Accept-Language", "Cache-Control", "Pragma", "Date", "Early-Data", "X-Http-Method-Override", "X-Method-Override",
		"X-Original-Url", "X-Rewrite-Url", "X-Forwarded", "X-Host", "X-Real-Ip", "X-", "Token"} {
		if _, err := ParseAuthStyle("header:" + h); err == nil {
			t.Errorf("header:%s accepted", h)
		}
	}
	for _, h := range []string{"X-Api-Token", "X-Auth-Key", "x-custom-key"} {
		if _, err := ParseAuthStyle("header:" + h); err != nil {
			t.Errorf("header:%s refused", h)
		}
	}
}

func TestScrubNeedlesCoverEscapedForms(t *testing.T) {
	sec := []byte("usr:p@ss/w+rd=XYZ")
	needles := scrubNeedles(sec, AuthSlot{Kind: "basic"})
	text := "a " + url.QueryEscape("p@ss/w+rd=XYZ") + " b " + lowerHexEscapes(url.QueryEscape("p@ss/w+rd=XYZ")) +
		" c " + strings.ReplaceAll("p@ss/w+rd=XYZ", "/", `\/`) + " d " + base64.URLEncoding.EncodeToString(sec)
	out := scrubStringNeedles(text, needles)
	for _, n := range needles {
		if strings.Contains(out, string(n)) {
			t.Fatalf("form %q survived in %q", n, out)
		}
	}
}

// FuzzMultiScrub: with several forms scrubbed by the chained
// writer, no form survives in the output, for any chunking.
func FuzzMultiScrub(f *testing.F) {
	f.Add([]byte("u:]a]aXYZ"), []byte("x]a]aXYZ dTpdYV1hWFla y"), uint8(3))
	f.Add([]byte("me:REDACTED-BY"), []byte("[REDACTED-BY-1KEY]REDACTED-BY"), uint8(1))
	f.Fuzz(func(t *testing.T, secret, payload []byte, c uint8) {
		if len(secret) < 4 || len(secret) > 64 || len(payload) > 4096 {
			return
		}
		needles := scrubNeedles(secret, AuthSlot{Kind: "basic"})
		var out bytes.Buffer
		m := newMultiScrubWriter(&out, needles)
		step := int(c)%13 + 1
		for i := 0; i < len(payload); i += step {
			j := min(i+step, len(payload))
			_, _ = m.Write(payload[i:j])
			_ = m.flushSafe()
		}
		_ = m.Close()
		for _, n := range needles {
			if bytes.Contains(lowerASCII(out.Bytes()), lowerASCII(n)) {
				t.Fatalf("needle %q survived in %q", n, out.Bytes())
			}
		}
	})
}

// Review F-03: a request carrying both Content-Length and Transfer-Encoding:
// chunked must not desynchronise the connection. Go's net/http server resolves
// the ambiguity before the handler runs (it deletes the Content-Length header
// and exposes ContentLength == -1 with TransferEncoding ["chunked"]), so an
// explicit handler-side check would be dead code. This test drives the real
// proxy over a raw keep-alive connection: the chunked body is forwarded once
// with no injected second request, and a second request on the same connection
// is still served normally.
func TestProxyDualContentLengthAndTransferEncodingNoDesync(t *testing.T) {
	for _, cl := range []string{"5", "999"} {
		t.Run("content-length-"+cl, func(t *testing.T) {
			e := newEnv(t, "api.openai.com", AuthBearer)
			addr := e.proxy.Listener.Addr().String()
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			body1 := `{"model":"x"}`
			body2 := `{"q":22}`
			raw := fmt.Sprintf("POST /prov/v1/chat/completions HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nTransfer-Encoding: chunked\r\nContent-Length: %s\r\nConnection: keep-alive\r\n\r\n%x\r\n%s\r\n0\r\n\r\n",
				addr, testPH, cl, len(body1), body1)
			if _, err := io.WriteString(conn, raw); err != nil {
				t.Fatal(err)
			}
			br := bufio.NewReader(conn)
			resp1, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
			if err != nil {
				t.Fatalf("read first response: %v", err)
			}
			rb1, _ := io.ReadAll(resp1.Body)
			resp1.Body.Close()
			if resp1.StatusCode != 200 {
				t.Fatalf("first status %d: %s", resp1.StatusCode, rb1)
			}
			if got := e.up.Requests(); len(got) != 1 {
				t.Fatalf("upstream saw %d requests after the first call, want 1", len(got))
			}
			if up := e.up.Last(); up.Body != body1 {
				t.Fatalf("upstream body = %q, want %q", up.Body, body1)
			}

			// Second request on the same connection must be handled cleanly.
			raw2 := fmt.Sprintf("POST /prov/v1/chat/completions HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
				addr, testPH, len(body2), body2)
			if _, err := io.WriteString(conn, raw2); err != nil {
				t.Fatal(err)
			}
			resp2, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
			if err != nil {
				t.Fatalf("read second response: %v", err)
			}
			rb2, _ := io.ReadAll(resp2.Body)
			resp2.Body.Close()
			if resp2.StatusCode != 200 {
				t.Fatalf("second status %d: %s", resp2.StatusCode, rb2)
			}
			got := e.up.Requests()
			if len(got) != 2 {
				t.Fatalf("upstream saw %d requests total, want 2", len(got))
			}
			if got[1].Body != body2 {
				t.Fatalf("second upstream body = %q, want %q", got[1].Body, body2)
			}
		})
	}
}
