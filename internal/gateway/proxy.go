package gateway

// 1Key loopback proxy (data plane). Requests arrive at
// http://127.0.0.1:<port>/<key-name>/<provider path> carrying a 1Key
// placeholder in the provider's usual auth slot. The proxy asks the Resolver
// for a Grant, replaces the placeholder with the real key in exactly one
// header, forwards over TLS to the grant's allow-listed host only, and streams
// the response back with any occurrence of the real key scrubbed.
//
// Refused (never forwarded): non-loopback Host headers (DNS rebinding),
// any browser request (Origin or Sec-Fetch-* present, same-site included), missing/ambiguous/unknown/
// revoked/expired placeholders, placeholders for another route, placeholders
// smuggled into any other header, query parameter or path, upstream
// redirects, and upgrade/CONNECT requests.

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"1api.local/core/internal/logx"
)

const (
	maxRequestBody     = 32 << 20
	defaultHeaderWait  = 5 * time.Minute
	defaultCallTimeout = 30 * time.Minute
)

var routeRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,39}$`)

// ProxyOptions configures the proxy.
type ProxyOptions struct {
	Resolver Resolver
	Logger   *logx.Logger
	// Port is the loopback port the proxy listens on; Host headers must name a
	// loopback host with this port. Zero accepts any port (tests only).
	Port int
	// Test hooks (nil in production): extra trusted roots for a mock upstream
	// and a dial redirect from "<host>:443" to the mock's address.
	RootCAs      *x509.CertPool
	DialOverride func(hostport string) (string, bool)
	// HeaderTimeout bounds the wait for upstream response headers.
	HeaderTimeout time.Duration
}

// Proxy is the 1Key data-plane handler.
type Proxy struct {
	res  Resolver
	log  *logx.Logger
	port int
	rt   roundTripper

	cmu      sync.Mutex
	refusals map[string]int64
	lastLog  map[string]time.Time
}

// refuse counts a refusal that happened before any placeholder resolved to a
// key. These are NOT written to the signed audit log (anyone, including a web
// page, can trigger them); they are counted in memory and logged
// at most once a minute per reason.
func (p *Proxy) refuse(code, route string) {
	p.cmu.Lock()
	p.refusals[code]++
	n := p.refusals[code]
	logIt := time.Since(p.lastLog[code]) > time.Minute
	if logIt {
		p.lastLog[code] = time.Now()
	}
	p.cmu.Unlock()
	if logIt {
		p.log.Warn("proxy refused request(s) before authentication", logx.String("reason", code), logx.String("route", route), logx.Int("total", n))
	}
}

// CloseIdle drops pooled upstream connections (called on lock).
func (p *Proxy) CloseIdle() {
	if c, ok := p.rt.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

// NewProxy validates options and returns the proxy handler.
func NewProxy(opts ProxyOptions) (*Proxy, error) {
	if opts.Resolver == nil {
		return nil, errors.New("gateway: resolver is required")
	}
	lg := opts.Logger
	if lg == nil {
		lg = logx.Discard()
	}
	ht := opts.HeaderTimeout
	if ht <= 0 {
		ht = defaultHeaderWait
	}
	return &Proxy{res: opts.Resolver, log: lg, port: opts.Port, rt: newUpstreamTransport(opts.RootCAs, opts.DialOverride, ht),
		refusals: map[string]int64{}, lastLog: map[string]time.Time{}}, nil
}

// proxyError writes a fixed JSON error in a shape most SDKs surface verbatim.
func proxyError(w http.ResponseWriter, status int, code, msg string) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	b, _ := json.Marshal(map[string]any{"error": map[string]string{"type": "1key_error", "code": code, "message": msg}})
	_, _ = w.Write(append(b, '\n'))
}

// IsLoopbackHostHeader reports whether hostport names a loopback host
// (127.0.0.0/8, ::1 or "localhost") with the given port (any port if 0).
func IsLoopbackHostHeader(hostport string, port int) bool {
	host, p, err := net.SplitHostPort(hostport)
	if err != nil {
		return false
	}
	if port != 0 && p != strconv.Itoa(port) {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

var hopHeaders = map[string]bool{
	"Connection": true, "Keep-Alive": true, "Proxy-Authenticate": true, "Proxy-Authorization": true,
	"Proxy-Connection": true, "Te": true, "Trailer": true, "Transfer-Encoding": true, "Upgrade": true,
}

// strippedRequestHeaders never reach the upstream: auth slots (re-set by the
// proxy), forwarding metadata that would reveal local details, cookies and
// encoding negotiation (the scrubber needs identity encoding).
var strippedRequestHeaders = map[string]bool{
	"Host": true, "Authorization": true, "X-Api-Key": true, "X-Goog-Api-Key": true, "Cookie": true,
	"Forwarded": true, "X-Forwarded-For": true, "X-Forwarded-Host": true, "X-Forwarded-Proto": true,
	"X-Real-Ip": true, "Accept-Encoding": true, "Origin": true, "Referer": true,
}

var strippedResponseHeaders = map[string]bool{"Set-Cookie": true, "Alt-Svc": true}

const (
	phNone = iota
	phOK
	phAmbiguous
	phSmuggled
)

// placeholderFound is one inbound occurrence of the placeholder.
type placeholderFound struct {
	slot AuthSlot
}

// standardSlots are accepted for every key (what common SDKs send); a key
// with a custom style additionally accepts its own slot.
var standardSlots = map[string]bool{"bearer": true, "header:X-Api-Key": true, "header:X-Goog-Api-Key": true, "query:key": true, "basic": true}

func isPlaceholderValue(v string) bool {
	return strings.HasPrefix(v, PlaceholderPrefix) && !strings.ContainsAny(v, " \t,;:")
}

// decodeBasic accepts padded/unpadded standard and URL-safe base64.
func decodeBasic(s string) ([]byte, bool) {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, true
		}
	}
	return nil, false
}

// extractPlaceholder finds the placeholder in Authorization (Bearer or Basic),
// in any header whose whole value is a placeholder, or in any query parameter
// whose value is one. All occurrences must be the same value. A "1k_" marker
// anywhere else in a header or the query is smuggling.
func extractPlaceholder(r *http.Request) (string, []AuthSlot, int) {
	var vals []string
	var slots []AuthSlot
	add := func(v string, slot AuthSlot) {
		vals = append(vals, v)
		slots = append(slots, slot)
	}
	for _, v := range r.Header.Values("Authorization") {
		fields := strings.Fields(v)
		switch {
		case len(fields) == 2 && strings.EqualFold(fields[0], "Bearer"):
			if isPlaceholderValue(fields[1]) {
				add(fields[1], AuthSlot{Kind: "bearer"})
			} else if containsPlaceholderMarker(v) {
				return "", nil, phAmbiguous
			}
		case len(fields) == 2 && strings.EqualFold(fields[0], "Basic"):
			raw, ok := decodeBasic(fields[1])
			if !ok || containsPlaceholderMarker(fields[1]) {
				// Undecodable Basic credentials could hide a placeholder:
				// refuse, as any unknown Authorization form is.
				return "", nil, phAmbiguous
			}
			cred := string(raw)
			if _, pass, ok := strings.Cut(cred, ":"); ok && isPlaceholderValue(pass) {
				add(pass, AuthSlot{Kind: "basic"})
			} else if isPlaceholderValue(cred) {
				add(cred, AuthSlot{Kind: "basic"})
			} else if containsPlaceholderMarker(cred) {
				return "", nil, phAmbiguous
			}
		case len(fields) == 1 && isPlaceholderValue(fields[0]):
			add(fields[0], AuthSlot{Kind: "authorization"})
		case len(fields) == 2 && schemeWord(fields[0]) && isPlaceholderValue(fields[1]):
			add(fields[1], AuthSlot{Kind: "authorization", Name: fields[0]})
		default:
			if containsPlaceholderMarker(v) {
				return "", nil, phAmbiguous
			}
		}
	}
	for k, vs := range r.Header {
		ck := http.CanonicalHeaderKey(k)
		if ck == "Authorization" {
			continue
		}
		for _, v := range vs {
			if isPlaceholderValue(v) {
				add(v, AuthSlot{Kind: "header", Name: ck})
			} else if containsPlaceholderMarker(v) {
				return "", nil, phSmuggled
			}
		}
	}
	for name, vs := range r.URL.Query() {
		for _, v := range vs {
			if isPlaceholderValue(v) {
				add(v, AuthSlot{Kind: "query", Name: name})
			} else if containsPlaceholderMarker(v) || containsPlaceholderMarker(name) {
				return "", nil, phSmuggled
			}
		}
	}
	if len(vals) == 0 {
		return "", nil, phNone
	}
	for _, v := range vals[1:] {
		if v != vals[0] {
			return "", nil, phAmbiguous
		}
	}
	return vals[0], slots, phOK
}

// hasDotSegment reports "." or ".." path segments after percent-decoding (catches ".%2e", "%2e.", "%2E%2E", ...).
func hasDotSegment(escapedPath string) bool {
	for _, seg := range strings.Split(escapedPath, "/") {
		u, err := url.PathUnescape(seg)
		if err != nil {
			return true
		}
		if u == "." || u == ".." || strings.ContainsAny(u, "/\\") {
			return true
		}
	}
	return false
}

func containsPlaceholderMarker(s string) bool {
	return strings.Contains(strings.ToLower(s), PlaceholderPrefix)
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// No explicit Content-Length + Transfer-Encoding check exists here on
	// purpose: Go's net/http server resolves that ambiguity
	// before the handler runs by dropping the Content-Length header and
	// framing the body with chunked encoding, so such a check could never
	// fire. TestProxyDualContentLengthAndTransferEncodingNoDesync proves the
	// proxy forwards the chunked body once with no desync on keep-alive.
	rec := CallRecord{Outcome: "denied"}
	resolved := false
	deny := func(status int, code, msg string) {
		rec.Reason, rec.Status = code, status
		proxyError(w, status, code, msg)
		if resolved {
			p.res.Record(r.Context(), rec)
		} else {
			p.refuse(code, rec.Route)
		}
	}
	if !IsLoopbackHostHeader(r.Host, p.port) {
		deny(http.StatusMisdirectedRequest, "bad_host", "1Key only answers requests addressed to 127.0.0.1/localhost on its own port.")
		return
	}
	// SDKs never send Origin or Sec-Fetch-*; browsers always send Sec-Fetch-* (even same-site, e.g. a page on another localhost port).
	if r.Header.Get("Origin") != "" || r.Header.Get("Sec-Fetch-Site") != "" || r.Header.Get("Sec-Fetch-Mode") != "" || r.Header.Get("Sec-Fetch-Dest") != "" {
		deny(http.StatusForbidden, "browser_origin", "1Key's proxy does not accept browser requests. Call it from your agent or SDK.")
		return
	}
	if r.Method == http.MethodConnect || r.Header.Get("Upgrade") != "" {
		deny(http.StatusBadRequest, "unsupported", "1Key does not proxy CONNECT or protocol upgrades.")
		return
	}
	escaped := r.URL.EscapedPath()
	route, rest, _ := strings.Cut(strings.TrimPrefix(escaped, "/"), "/")
	rec.Route = route
	if !routeRE.MatchString(route) {
		deny(http.StatusNotFound, "no_route", "Unknown 1Key route. Use the base URL that `1key use` wrote to your .env (http://127.0.0.1:<port>/<key-name>/...).")
		return
	}
	rest = "/" + rest
	if hasDotSegment(rest) {
		deny(http.StatusBadRequest, "bad_path", "Path traversal is not allowed.")
		return
	}
	placeholder, slots, phState := extractPlaceholder(r)
	if phState == phSmuggled {
		deny(http.StatusBadRequest, "placeholder_smuggling", "A 1Key placeholder appears inside another value. Send it alone, in the auth header or parameter.")
		return
	}
	if phState == phAmbiguous {
		deny(http.StatusBadRequest, "ambiguous_placeholder", "Send exactly one 1Key placeholder, in one auth slot (Authorization: Bearer/Basic, x-api-key, x-goog-api-key, the key's custom header, or ?key=).")
		return
	}
	if phState != phOK {
		deny(http.StatusUnauthorized, "missing_placeholder", "No 1Key placeholder (1k_…) found in the request's auth header or key parameter. Run `1key use <project>` and reload your .env.")
		return
	}
	if containsPlaceholderMarker(rest) {
		deny(http.StatusBadRequest, "placeholder_smuggling", "A 1Key placeholder appears in the URL path. Remove it.")
		return
	}
	// Every slot that carried the placeholder is removed from the outbound
	// request; the real key is then placed only in the grant's own slot.
	dropHeader := map[string]bool{}
	q := r.URL.Query()
	for _, sl := range slots {
		switch sl.Kind {
		case "header":
			dropHeader[sl.Name] = true
		case "query":
			q.Del(sl.Name)
		}
	}
	rawQuery := q.Encode()
	// Headers named in Connection are hop-by-hop too.
	connHeaders := map[string]bool{}
	for _, v := range r.Header.Values("Connection") {
		for _, f := range strings.Split(v, ",") {
			if f = strings.TrimSpace(f); f != "" {
				connHeaders[http.CanonicalHeaderKey(f)] = true
			}
		}
	}
	out := make(http.Header)
	for k, vs := range r.Header {
		ck := http.CanonicalHeaderKey(k)
		if hopHeaders[ck] || connHeaders[ck] || dropHeader[ck] || strippedRequestHeaders[ck] || strings.HasPrefix(ck, "Sec-") {
			continue
		}
		for _, v := range vs {
			out.Add(ck, v)
		}
	}

	rctx := r.Context()
	if la, ok := rctx.Value(http.LocalAddrContextKey).(net.Addr); ok {
		rctx = WithPeer(rctx, Peer{Remote: r.RemoteAddr, Local: la.String()})
	}
	grant, err := p.res.Resolve(rctx, route, placeholder)
	if err != nil {
		// Only refusals tied to a real, known placeholder are audited.
		resolved = !errors.Is(err, ErrUnknownPlaceholder) && !errors.Is(err, ErrWrongRoute)
		switch {
		case errors.Is(err, ErrLocked):
			deny(http.StatusLocked, "locked", "1Key is locked. Run `1key unlock`, then retry.")
		case errors.Is(err, ErrRevoked):
			deny(http.StatusForbidden, "revoked", "This placeholder or its key was revoked. Run `1key use <project>` to get a fresh one.")
		case errors.Is(err, ErrExpired):
			deny(http.StatusUnauthorized, "expired", "This placeholder expired. Run `1key use <project>` to get a fresh one.")
		case errors.Is(err, ErrWrongProcess):
			deny(http.StatusForbidden, "wrong_process", "This 1Key run key only works for the program `1key exec` started (and its child processes).")
		case errors.Is(err, ErrLimit):
			deny(http.StatusTooManyRequests, "limit_reached", "This 1Key run key reached its request limit. Start the agent again with `1key exec`, or raise --max-requests/--rate.")
		case errors.Is(err, ErrUnknownPlaceholder), errors.Is(err, ErrWrongRoute):
			// Same answer for both so a caller can't probe which route a
			// placeholder belongs to.
			deny(http.StatusUnauthorized, "unknown_placeholder", "1Key does not recognise this placeholder on this route. Check the base URL in your .env, or run `1key use <project>` again.")
		default:
			deny(http.StatusServiceUnavailable, "unavailable", "1Key could not load this key right now. Run `1key doctor`.")
		}
		return
	}
	resolved = true
	keySlot, err := ParseAuthStyle(grant.AuthStyle)
	if err != nil {
		grant.Secret.Release()
		deny(http.StatusBadGateway, "bad_upstream", "This key has an invalid auth style. Re-add it with `1key add`.")
		return
	}
	for _, sl := range slots {
		own := sl == keySlot || sl.Kind == "authorization" && keySlot.Kind == sl.Kind && strings.EqualFold(sl.Name, keySlot.Name)
		if !standardSlots[sl.String()] && !own {
			grant.Secret.Release()
			deny(http.StatusBadRequest, "placeholder_smuggling", "A 1Key placeholder appears in "+sl.String()+", which is not this key's auth slot.")
			return
		}
	}
	defer grant.Secret.Release()
	rec.KeyName, rec.Project = grant.KeyName, grant.Project
	host := strings.ToLower(grant.UpstreamHost)
	if host == "" || strings.ContainsAny(host, ":/@?#") {
		deny(http.StatusBadGateway, "bad_upstream", "This key has no valid upstream host. Re-add it with `1key add`.")
		return
	}

	target := &url.URL{Scheme: "https", Host: host, RawPath: rest, RawQuery: rawQuery}
	if unesc, err := url.PathUnescape(rest); err == nil {
		target.Path = unesc
	} else {
		deny(http.StatusBadRequest, "bad_path", "The request path is not valid.")
		return
	}
	ctx, cancel := context.WithTimeout(withAllowedHost(r.Context(), host), defaultCallTimeout)
	defer cancel()
	if grant.Cancel != nil || grant.CancelRun != nil {
		go func() {
			select { // a nil channel never fires
			case <-grant.Cancel:
				cancel()
			case <-grant.CancelRun:
				cancel()
			case <-ctx.Done():
			}
		}()
	}
	body := &countingReader{r: http.MaxBytesReader(w, r.Body, maxRequestBody)}
	outReq, err := http.NewRequestWithContext(ctx, r.Method, target.String(), body)
	if err != nil {
		deny(http.StatusBadRequest, "bad_request", "The request could not be forwarded.")
		return
	}
	outReq.ContentLength = r.ContentLength
	outReq.Header = out
	outReq.Header.Set("Accept-Encoding", "identity")
	outReq.Host = host

	var status int
	var bytesOut int64
	useErr := grant.Secret.Use(func(secret []byte) error {
		needles := scrubNeedles(secret, keySlot)
		switch keySlot.Kind {
		case "bearer":
			outReq.Header.Set("Authorization", "Bearer "+string(secret))
		case "basic":
			outReq.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString(secret))
		case "authorization":
			outReq.Header.Set("Authorization", strings.TrimPrefix(keySlot.Name+" ", " ")+string(secret))
		case "header":
			outReq.Header.Set(keySlot.Name, string(secret))
		case "query":
			qq := outReq.URL.Query()
			for name := range qq { // no case-variant duplicates next to the real key
				if strings.EqualFold(name, keySlot.Name) {
					qq.Del(name)
				}
			}
			qq.Set(keySlot.Name, string(secret))
			outReq.URL.RawQuery = qq.Encode()
		default:
			return errBadAuthStyle
		}
		rec.Host = host // from here on something may have left this computer
		resp, err := p.rt.RoundTrip(outReq)
		outReq.Header.Del("Authorization")
		if keySlot.Kind == "header" {
			outReq.Header.Del(keySlot.Name)
		}
		outReq.URL.RawQuery = rawQuery
		if err != nil {
			return errUpstream
		}
		defer resp.Body.Close()
		switch resp.StatusCode {
		case 301, 302, 303, 307, 308:
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
			return errRedirect
		}
		if resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.Header.Get("Location") != "" {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
			return errRedirect
		}
		// We asked for identity; anything else would hide the key from the
		// scrubber, so refuse it.
		if ce := strings.TrimSpace(resp.Header.Get("Content-Encoding")); ce != "" && !strings.EqualFold(ce, "identity") {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
			return errEncoding
		}
		h := w.Header()
		respConn := map[string]bool{}
		for _, v := range resp.Header.Values("Connection") {
			for _, f := range strings.Split(v, ",") {
				if f = strings.TrimSpace(f); f != "" {
					respConn[http.CanonicalHeaderKey(f)] = true
				}
			}
		}
		for k, vs := range resp.Header {
			ck := http.CanonicalHeaderKey(k)
			if hopHeaders[ck] || respConn[ck] || strippedResponseHeaders[ck] || ck == "Content-Length" {
				continue
			}
			for _, v := range vs {
				h.Add(ck, scrubStringNeedles(v, needles))
			}
		}
		h.Set("X-1Key-Route", grant.KeyName)
		status = resp.StatusCode
		w.WriteHeader(resp.StatusCode)
		sw := newMultiScrubWriter(w, needles)
		n, readErr := copyFlush(sw, resp.Body, w)
		_ = sw.Close()
		bytesOut = n
		if readErr != nil {
			return errBrokeOff
		}
		return nil
	})
	rec.BytesIn = body.n
	switch {
	case errors.Is(useErr, errRedirect):
		rec.Outcome = "denied"
		deny(http.StatusBadGateway, "upstream_redirect", "The provider answered with a redirect; 1Key never follows redirects with your key.")
		return
	case errors.Is(useErr, errEncoding):
		rec.Outcome = "denied"
		deny(http.StatusBadGateway, "upstream_encoding", "The provider sent a compressed response although 1Key asked for none; 1Key refuses responses it cannot scrub.")
		return
	case errors.Is(useErr, errBrokeOff):
		rec.Outcome, rec.Reason, rec.Status, rec.BytesOut = "error", "answer_broke_off", status, bytesOut
		p.res.Record(r.Context(), rec)
		// The status has been sent already. Ending normally would make half an
		// answer look like a whole one.
		if in, ok := w.(interface{ BrokeOff() }); ok {
			in.BrokeOff()
			return
		}
		panic(http.ErrAbortHandler) // net/http closes the connection
	case errors.Is(useErr, errUpstream):
		rec.Outcome = "error"
		rec.Reason, rec.Status = "upstream_unreachable", http.StatusBadGateway
		proxyError(w, http.StatusBadGateway, "upstream_unreachable", "Could not reach "+host+" over HTTPS. Check your internet connection and try again.")
		p.res.Record(r.Context(), rec)
		return
	case useErr != nil:
		rec.Outcome = "error"
		rec.Reason, rec.Status = "internal", http.StatusInternalServerError
		proxyError(w, http.StatusInternalServerError, "internal", "1Key hit an internal error. Run `1key doctor`.")
		p.res.Record(r.Context(), rec)
		return
	}
	rec.Outcome, rec.Reason, rec.Status, rec.BytesOut = "allowed", "ok", status, bytesOut
	p.res.Record(r.Context(), rec)
}

var (
	errRedirect     = errors.New("upstream redirect")
	errEncoding     = errors.New("upstream content encoding")
	errUpstream     = errors.New("upstream unreachable")
	errBrokeOff     = errors.New("upstream answer broke off")
	errBadAuthStyle = errors.New("bad auth style")
)

type countingReader struct {
	r io.ReadCloser
	n int64
}

func (c *countingReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.n += int64(n)
	return n, err
}

func (c *countingReader) Close() error { return c.r.Close() }

// copyFlush copies src to dst, flushing after every chunk so streamed (SSE)
// responses reach the agent promptly. The error is a failure to read src; a
// caller that has gone or wants no more is not one.
func copyFlush(dst interface {
	io.Writer
	flushSafe() error
}, src io.Reader, w http.ResponseWriter) (int64, error) {
	rc := http.NewResponseController(w)
	buf := make([]byte, 32<<10)
	var total int64
	for {
		n, err := src.Read(buf)
		if n > 0 {
			total += int64(n)
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return total, nil
			}
			_ = dst.flushSafe()
			_ = rc.Flush()
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return total, nil
			}
			return total, err
		}
	}
}
