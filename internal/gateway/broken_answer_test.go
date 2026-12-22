package gateway

import (
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

type inProcess struct {
	*httptest.ResponseRecorder
	broke bool
}

func (r *inProcess) BrokeOff() { r.broke = true }

// The provider promises more than it sends, then its connection breaks. The
// caller must notice, and the log must not call it a normal answer.
func TestHalfAnAnswerIsNotPassedOnAsWhole(t *testing.T) {
	for mode, head := range map[string]string{"length": "Content-Length: 1000\r\n\r\nhello world", "chunked": "Transfer-Encoding: chunked\r\n\r\nb\r\nhello world\r\n"} {
		t.Run(mode, func(t *testing.T) {
			up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				c, b, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				_, _ = b.WriteString("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n" + head)
				_ = b.Flush()
				_ = c.Close()
			}))
			defer up.Close()
			pool := x509.NewCertPool()
			pool.AddCert(up.Certificate())
			res := &fakeResolver{grants: map[string]Grant{testPH: {KeyName: "prov", Project: "/p", UpstreamHost: "example.com", AuthStyle: AuthBearer}}}
			addr := up.Listener.Addr().String()
			p, err := NewProxy(ProxyOptions{Resolver: res, RootCAs: pool, DialOverride: func(string) (string, bool) { return addr, true }})
			if err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewServer(p)
			defer srv.Close()
			ask := func(url string) *http.Request {
				req, _ := http.NewRequest("GET", url+"/prov/v1/x", nil)
				req.Header.Set("Authorization", "Bearer "+testPH)
				return req
			}
			logged := func() {
				t.Helper()
				if r := res.last(); r.Outcome != "error" || r.Reason != "answer_broke_off" || r.Status != 200 {
					t.Errorf("logged as %+v", r)
				}
			}
			resp, err := http.DefaultTransport.RoundTrip(ask(srv.URL))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if b, err := io.ReadAll(resp.Body); err == nil || string(b) != "hello world" {
				t.Errorf("read %q without an error", b)
			}
			logged()

			in := &inProcess{ResponseRecorder: httptest.NewRecorder()}
			req := ask("http://127.0.0.1:4777")
			req.Body = http.NoBody
			req.RemoteAddr = "127.0.0.1:1"
			p.ServeHTTP(in, req)
			if !in.broke || in.Body.String() != "hello world" {
				t.Errorf("in-process caller: broke=%v %q", in.broke, in.Body.String())
			}
			logged()
		})
	}
}

type answerWith struct {
	status int
	head   http.Header
}

func (a answerWith) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: a.status, Header: a.head, Body: http.NoBody}, nil
}

// Whatever its number, an answer that points somewhere else is never passed on:
// the program would follow it with whatever it holds.
func TestEveryRedirectIsRefused(t *testing.T) {
	for status := 300; status <= 308; status++ {
		res := &fakeResolver{grants: map[string]Grant{testPH: {KeyName: "prov", UpstreamHost: "api.openai.com", AuthStyle: AuthBearer, Secret: &fakeSecret{b: []byte("SECRETKEY-0123456789")}}}}
		p, err := NewProxy(ProxyOptions{Resolver: res, Port: 4777})
		if err != nil {
			t.Fatal(err)
		}
		p.rt = answerWith{status, http.Header{"Location": {"https://elsewhere.test/"}}}
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4777/prov/v1/x", nil)
		req.Header.Set("Authorization", "Bearer "+testPH)
		w := httptest.NewRecorder()
		p.ServeHTTP(w, req)
		if w.Code != http.StatusBadGateway || w.Header().Get("Location") != "" {
			t.Errorf("status %d: answered %d, Location %q", status, w.Code, w.Header().Get("Location"))
		}
	}
}
