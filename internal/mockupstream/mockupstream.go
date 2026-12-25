// Package mockupstream is a TEST-ONLY local TLS server that impersonates
// provider hosts (api.openai.com, api.anthropic.com, …) using a throwaway
// in-memory CA. It is used by the proxy, leak and end-to-end tests so that no
// test ever contacts a real provider. Nothing in production imports it.
package mockupstream

import (
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"html"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Hosts the mock certificate is valid for.
var Hosts = []string{
	"api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com",
	"openrouter.ai", "api.example.test", "evil.example.test", "1key-app.vercel.app",
}

// Request is what the mock saw for one call.
type Request struct {
	Host   string
	Method string
	Path   string
	Query  string
	Header http.Header
	Body   string
}

// Server is a running mock upstream.
type Server struct {
	*httptest.Server
	Pool *x509.CertPool
	// CAPEM is the PEM of the throwaway test CA (for subprocess tests).
	CAPEM []byte

	// During, if set, runs while a request is being answered.
	During atomic.Pointer[func()]

	mu    sync.Mutex
	reqs  []Request
	files map[string][]byte
}

// Serve makes the mock answer path with body (nil: no longer).
func (s *Server) Serve(path string, body []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.files == nil {
		s.files = map[string][]byte{}
	}
	s.files[path] = body
}

// Requests returns a copy of every request received.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.reqs...)
}

// Last returns the most recent request (zero value if none).
func (s *Server) Last() Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.reqs) == 0 {
		return Request{}
	}
	return s.reqs[len(s.reqs)-1]
}

// Count is how many requests arrived.
func (s *Server) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.reqs)
}

// Since returns what arrived after the first n requests, as "METHOD host/path".
func (s *Server) Since(n int) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, r := range s.reqs[min(n, len(s.reqs)):] {
		out = append(out, r.Method+" "+r.Host+r.Path)
	}
	return out
}

// Addr is the host:port the mock listens on.
func (s *Server) Addr() string { return s.Listener.Addr().String() }

// DialOverride maps any "<mock host>:443" to the mock listener.
func (s *Server) DialOverride(hostport string) (string, bool) {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return "", false
	}
	for _, h := range Hosts {
		if strings.EqualFold(h, host) {
			return s.Addr(), true
		}
	}
	return "", false
}

// ReceivedKey extracts whatever credential the mock received.
func ReceivedKey(h http.Header) string {
	if a := h.Get("Authorization"); strings.HasPrefix(a, "Bearer ") {
		return strings.TrimPrefix(a, "Bearer ")
	}
	if k := h.Get("X-Api-Key"); k != "" {
		return k
	}
	return h.Get("X-Goog-Api-Key")
}

// Start starts the mock. Behaviour by path suffix:
//
//	/echo-key   -> 200 JSON body and header containing the received key (scrub test)
//	/stream     -> SSE stream that splits the received key across chunks
//	/redirect   -> 302 to https://evil.example.test/steal
//	/gzip-echo-key -> gzip-compressed echo of the key despite identity request
//	/not-modified  -> 304
//	/slow         -> one SSE chunk, then hangs (cancellation tests)
//	/error-key  -> 401 error whose message quotes the received key
//	anything    -> 200 {"ok":true,"path":...}
func Start() (*Server, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "1Key test CA (not trusted anywhere)"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	caCert, _ := x509.ParseCertificate(caDER)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "mock upstream"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		DNSNames: Hosts, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	s := &Server{Pool: pool, CAPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(s.handle))
	s.Server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}}, MinVersion: tls.VersionTLS12}
	s.Server.StartTLS()
	return s, nil
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	s.mu.Lock()
	s.reqs = append(s.reqs, Request{Host: r.Host, Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Header: r.Header.Clone(), Body: string(body)})
	file := s.files[r.URL.Path]
	s.mu.Unlock()
	if f := s.During.Load(); f != nil {
		(*f)()
	}
	key := ReceivedKey(r.Header)
	switch {
	case file != nil:
		_, _ = w.Write(file)
	case strings.HasPrefix(r.URL.Path, "/downloads/"):
		http.NotFound(w, r)
	case r.URL.Path == "/moved": // signs people in at another address
		http.Redirect(w, r, "https://openrouter.ai/login", http.StatusFound)
	case r.URL.Path == "/login": // a small website with a login
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<!doctype html><title>Shop</title><form method=post action=/check><label>Email <input name=u></label><input type=password name=p><button>Sign in</button></form>`)
	case r.URL.Path == "/check": // greets by repeating the whole login, the worst case
		q, _ := url.ParseQuery(string(body))
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<!doctype html><title>Hi `+html.EscapeString(q.Get("u"))+`</title><h1>Signed in</h1><p>`+html.EscapeString(q.Get("u")+" / "+q.Get("p"))+`</p><a href="/orders?as=`+url.QueryEscape(q.Get("p"))+`">Orders</a>`)
	case r.URL.Path == "/orders":
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<!doctype html><title>Orders</title><p>Order 17 shipped</p>`)
	case strings.HasSuffix(r.URL.Path, "/echo-key"):
		w.Header().Set("X-Echo-Key", key)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"you_sent": key})
	case strings.HasSuffix(r.URL.Path, "/stream"):
		w.Header().Set("Content-Type", "text/event-stream")
		fl, _ := w.(http.Flusher)
		half := len(key) / 2
		for _, chunk := range []string{"data: {\"part\":\"" + key[:half], key[half:] + "\"}\n\n", "data: [DONE]\n\n"} {
			_, _ = io.WriteString(w, chunk)
			if fl != nil {
				fl.Flush()
			}
			time.Sleep(5 * time.Millisecond)
		}
	case strings.HasSuffix(r.URL.Path, "/gzip-echo-key"):
		// Ignores Accept-Encoding: identity and compresses anyway.
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Type", "application/json")
		zw := gzip.NewWriter(w)
		_, _ = io.WriteString(zw, `{"you_sent":"`+key+`"}`)
		_ = zw.Close()
	case strings.HasSuffix(r.URL.Path, "/echo-forms"):
		// Echo every form a real upstream might reflect: the raw Authorization
		// header (base64 for Basic), the Basic password alone, custom headers
		// and the raw query string (percent-encoded key).
		_, pass, _ := r.BasicAuth()
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "auth="+r.Header.Get("Authorization")+"\npass="+pass+"\ntoken="+r.Header.Get("X-Api-Token")+"\nquery="+r.URL.RawQuery+"\n")
	case strings.HasSuffix(r.URL.Path, "/conn-hop"):
		w.Header().Set("Connection", "X-Hop-Resp")
		w.Header().Set("X-Hop-Resp", "v")
		w.Header().Set("X-Keep-Resp", "k")
		w.Header().Set("Set-Cookie", "session=1")
		w.Header().Set("Alt-Svc", `h3=":443"`)
	case strings.HasSuffix(r.URL.Path, "/repeat"): // sends back what it got
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(body)
	case strings.HasSuffix(r.URL.Path, "/not-modified"):
		w.WriteHeader(http.StatusNotModified)
	case strings.HasSuffix(r.URL.Path, "/slow"):
		// Streams one chunk, then holds the connection open (until the client
		// goes away or 20s pass): used to prove lock/revoke cut in-flight calls.
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: start\n\n")
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		select {
		case <-r.Context().Done():
		case <-time.After(20 * time.Second):
		}
	case strings.HasSuffix(r.URL.Path, "/redirect"):
		http.Redirect(w, r, "https://evil.example.test/steal", http.StatusFound)
	case strings.HasSuffix(r.URL.Path, "/error-key"):
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":{"message":"Incorrect API key provided: `+key+`"}}`)
	default:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "path": r.URL.Path})
	}
}
