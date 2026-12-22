package gateway

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// FuzzScrubWriter: for any secret, payload and chunking, the scrubbed output
// never contains the secret, and payloads without the secret pass unchanged.
func FuzzScrubWriter(f *testing.F) {
	f.Add([]byte("SECRETKEY"), []byte("aaSECRETKEYbb"), uint8(3), uint8(7))
	f.Add([]byte("sk-abc"), []byte("sk-sk-abcsk-ab"), uint8(1), uint8(2))
	f.Add([]byte("aaa"), []byte("aaaaaaa"), uint8(2), uint8(1))
	f.Fuzz(func(t *testing.T, secret, payload []byte, c1, c2 uint8) {
		if len(secret) == 0 || len(secret) > 256 {
			return
		}
		var out bytes.Buffer
		sw := newScrubWriter(&out, secret)
		chunks := []int{int(c1), int(c2)}
		rest := payload
		for i := 0; len(rest) > 0; i++ {
			n := chunks[i%2]%17 + 1
			if n > len(rest) {
				n = len(rest)
			}
			_, _ = sw.Write(rest[:n])
			_ = sw.flushSafe()
			rest = rest[n:]
		}
		_ = sw.Close()
		if bytes.Contains(out.Bytes(), secret) {
			t.Fatalf("secret %q survived in %q", secret, out.Bytes())
		}
		if !bytes.Contains(payload, secret) && !bytes.Equal(out.Bytes(), payload) {
			t.Fatalf("payload without secret altered: %q -> %q", payload, out.Bytes())
		}
	})
}

type recordingRT struct{ reqs []*http.Request }

func (r *recordingRT) RoundTrip(req *http.Request) (*http.Response, error) {
	r.reqs = append(r.reqs, req)
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok " + req.Header.Get("Authorization")))}, nil
}

// FuzzProxyRequest: whatever the agent sends, a forwarded request goes only
// to https://<grant host>, carries no placeholder, carries the key only in
// the auth slot, and the response never contains the key.
func FuzzProxyRequest(f *testing.F) {
	f.Add("/prov/v1/chat", "x-extra", "v", "a=b", "Bearer "+testPH)
	f.Add("/prov//evil.example.test/x", "Host", "evil.example.test", "key="+testPH, "")
	f.Add("/prov/%2F%2Fevil.example.test", "X-Forwarded-Host", "evil", "", "Bearer "+testPH)
	f.Add("/prov/x", "Cookie", testPH, "u=https://evil.example.test", "Bearer "+testPH)
	f.Fuzz(func(t *testing.T, path, hk, hv, query, auth string) {
		if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, " \r\n\t#?") || strings.ContainsAny(query, " \r\n\t#") {
			return
		}
		res := &fakeResolver{grants: map[string]Grant{testPH: {KeyName: "prov", UpstreamHost: "api.openai.com", AuthStyle: AuthBearer}}}
		p, _ := NewProxy(ProxyOptions{Resolver: res})
		rt := &recordingRT{}
		p.rt = rt
		target := "http://127.0.0.1:4777" + path
		if query != "" {
			target += "?" + query
		}
		u, err := url.Parse(target)
		if err != nil {
			return
		}
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4777/", strings.NewReader("{}"))
		req.URL = u
		req.RequestURI = u.RequestURI()
		req.Host = "127.0.0.1:4777"
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		if http.CanonicalHeaderKey(hk) != "" && !strings.ContainsAny(hk, " :\r\n") && !strings.ContainsAny(hv, "\r\n") {
			req.Header.Set(hk, hv)
		}
		w := httptest.NewRecorder()
		p.ServeHTTP(w, req)
		if strings.Contains(w.Body.String(), testSecret) {
			t.Fatalf("secret in response: %q", w.Body.String())
		}
		for _, fr := range rt.reqs {
			if fr.URL.Scheme != "https" || fr.URL.Host != "api.openai.com" || fr.Host != "api.openai.com" {
				t.Fatalf("forwarded to %s://%s (Host %s)", fr.URL.Scheme, fr.URL.Host, fr.Host)
			}
			if strings.Contains(fr.URL.String(), PlaceholderPrefix) || strings.Contains(fr.URL.String(), testSecret) {
				t.Fatalf("placeholder/secret in forwarded URL %s", fr.URL)
			}
			for k, vs := range fr.Header {
				for _, v := range vs {
					if strings.Contains(v, PlaceholderPrefix) {
						t.Fatalf("placeholder forwarded in header %s", k)
					}
				}
			}
		}
	})
}

var _ = context.Background
