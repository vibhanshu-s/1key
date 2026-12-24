package gateway

// Resolver contract between the 1Key proxy (data plane) and the 1Key service
// (control plane / vault owner). The gateway never imports the vault or the
// store: it receives a Grant carrying the allow-listed
// upstream host and a single-use SecretUse handle, and reports call metadata
// back through Record. Nothing in this file holds or formats secret bytes.

import (
	"context"
	"errors"
	"net/http"
	"strings"
)

// Auth styles a Grant can request. The proxy places the real key in exactly
// one slot, chosen by style. Besides these constants, "header:<Name>" (a
// custom header) and "query:<name>" (a URL query parameter, for APIs that
// accept nothing else) are valid; see ParseAuthStyle.
const (
	AuthBasic         = "basic"          // Authorization: Basic base64(<key>); store the key as "username:password"
	AuthBearer        = "bearer"         // Authorization: Bearer <key>
	AuthXAPIKey       = "x-api-key"      // x-api-key: <key> (Anthropic)
	AuthXGoogAPIKey   = "x-goog-api-key" // x-goog-api-key: <key> (Gemini)
	AuthPlain         = "authorization"  // Authorization: <key>; with ":<Word>" after it, Authorization: <Word> <key>
	PlaceholderPrefix = "1k_"
)

// Static resolver outcomes. The proxy maps each to a fixed, actionable
// response; none of them carry the placeholder or any secret.
var (
	ErrLocked             = errors.New("1key is locked")
	ErrUnknownPlaceholder = errors.New("unknown placeholder")
	ErrWrongRoute         = errors.New("placeholder does not belong to this route")
	ErrRevoked            = errors.New("placeholder or key revoked")
	ErrExpired            = errors.New("placeholder expired")
	ErrUnavailable        = errors.New("key temporarily unavailable")
	// ErrWrongProcess: a strict-mode (run) key was presented by a process
	// that is not the program `1key exec` launched or one of its children.
	ErrWrongProcess = errors.New("run key presented by another process")
	// ErrLimit: the run key's request budget or rate limit is used up.
	ErrLimit = errors.New("run key limit reached")
)

// Peer is the TCP connection a request arrived on, as the proxy saw it.
// Strict-mode keys use it to ask the OS which process opened the connection.
type Peer struct {
	Remote string // client address (host:port)
	Local  string // proxy's own address (host:port)
}

type peerKey struct{}

// WithPeer returns ctx carrying p.
func WithPeer(ctx context.Context, p Peer) context.Context {
	return context.WithValue(ctx, peerKey{}, p)
}

// PeerFrom returns the Peer stored by WithPeer.
func PeerFrom(ctx context.Context) (Peer, bool) {
	p, ok := ctx.Value(peerKey{}).(Peer)
	return p, ok && p.Remote != "" && p.Local != ""
}

// SecretUse is a single-use handle to a real key. Use passes the key bytes to
// fn and wipes them afterwards; Release wipes without using. The vault's
// CredentialUse satisfies this interface.
type SecretUse interface {
	Use(fn func(secret []byte) error) error
	Release()
}

// Grant is the resolved permission to forward one request.
type Grant struct {
	KeyName      string
	Project      string
	UpstreamHost string // the ONLY host the real key may be sent to (port 443, TLS)
	AuthStyle    string
	Secret       SecretUse
	// Cancel, when closed, aborts the forwarded call (used by lock and
	// revoke so in-flight streams stop holding the key). May be nil.
	Cancel <-chan struct{}
	// CancelRun, when closed, aborts calls made with one strict-mode run's
	// key only (ending one run must not cut off other agents). May be nil.
	CancelRun <-chan struct{}
}

// CallRecord is the metadata recorded for every proxied or refused call. It
// never contains the key, the placeholder or request/response bodies.
type CallRecord struct {
	Route    string
	KeyName  string
	Project  string
	Outcome  string // "allowed" | "denied" | "error"
	Reason   string // static reason code
	Status   int
	BytesIn  int64
	BytesOut int64
	Host     string // the website, once a request may have left for it
}

// Resolver resolves a placeholder presented on a route into a Grant.
type Resolver interface {
	Resolve(ctx context.Context, route, placeholder string) (*Grant, error)
	Record(ctx context.Context, rec CallRecord)
}

// AuthSlot is where a key goes (outbound) or a placeholder came from (inbound).
type AuthSlot struct {
	Kind string // "bearer" | "basic" | "authorization" | "header" | "query"
	Name string // the word, the canonical header name or the query parameter name
}

func (a AuthSlot) String() string {
	if a.Name == "" {
		return a.Kind
	}
	return a.Kind + ":" + a.Name
}

// forbiddenAuthHeaders can never carry a key: they are routing, framing,
// browser or forwarding headers the proxy controls or strips.
var forbiddenAuthHeaders = map[string]bool{
	"Host": true, "Content-Length": true, "Transfer-Encoding": true, "Connection": true, "Keep-Alive": true,
	"Upgrade": true, "Te": true, "Trailer": true, "Cookie": true, "Set-Cookie": true, "Origin": true,
	"Referer": true, "Forwarded": true, "Accept-Encoding": true, "Content-Encoding": true, "Content-Type": true,
	"Location": true, "Authorization": true, "Proxy-Authorization": true, "Proxy-Authenticate": true,
	"Proxy-Connection": true, "X-Real-Ip": true,
}

func isToken(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// keyHeaders are headers without "X-" that well-known APIs take a key in. A
// list, because other names (User-Agent, Via, ...) mean something to proxies.
var keyHeaders = map[string]bool{"Api-Key": true, "Apikey": true, "Api-Token": true, "Xi-Api-Key": true, "Private-Token": true, "Ocp-Apim-Subscription-Key": true}

// schemeWord reports whether w can stand before a key in Authorization: a
// plain word, and none that means more than "here is the key".
func schemeWord(w string) bool {
	if w == "" || len(w) > 30 {
		return false
	}
	for i := 0; i < len(w); i++ {
		if c := w[i]; !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 0 && (c == '-' || c >= '0' && c <= '9')) {
			return false
		}
	}
	switch l := strings.ToLower(w); l {
	case "bearer", "basic", "digest", "negotiate", "ntlm", "hoba", "mutual", "dpop":
		return false
	default:
		return !strings.HasPrefix(l, "aws4") && !strings.HasPrefix(l, "scram")
	}
}

// ParseAuthStyle validates an auth style and returns the slot the real key
// is placed in. Accepted: bearer, basic, x-api-key, x-goog-api-key,
// authorization, authorization:<Word>, header:<Name> (any safe token header)
// and query:<name>.
func ParseAuthStyle(style string) (AuthSlot, error) {
	switch style {
	case AuthBearer:
		return AuthSlot{Kind: "bearer"}, nil
	case AuthBasic:
		return AuthSlot{Kind: "basic"}, nil
	case AuthXAPIKey:
		return AuthSlot{Kind: "header", Name: "X-Api-Key"}, nil
	case AuthXGoogAPIKey:
		return AuthSlot{Kind: "header", Name: "X-Goog-Api-Key"}, nil
	case AuthPlain:
		return AuthSlot{Kind: "authorization"}, nil
	}
	kind, name, ok := strings.Cut(style, ":")
	if !ok || !isToken(name) {
		return AuthSlot{}, errBadAuthStyle
	}
	switch kind {
	case AuthPlain:
		if !schemeWord(name) {
			return AuthSlot{}, errBadAuthStyle
		}
		return AuthSlot{Kind: "authorization", Name: name}, nil
	case "header":
		// Allowlist: custom keys may only use one of keyHeaders, or an X-*
		// header that does not influence routing, method or forwarding. Everything else
		// (User-Agent, Via, Expect, Range, Content-*, If-*, Accept*, ...)
		// is refused, because proxies log or act on those headers.
		ck := http.CanonicalHeaderKey(name)
		lc := strings.ToLower(ck)
		if keyHeaders[ck] {
			return AuthSlot{Kind: "header", Name: ck}, nil
		}
		if !strings.HasPrefix(lc, "x-") || len(lc) < 3 || forbiddenAuthHeaders[ck] ||
			strings.HasPrefix(lc, "x-forwarded") || strings.HasPrefix(lc, "x-original") || strings.HasPrefix(lc, "x-rewrite") ||
			strings.Contains(lc, "override") || lc == "x-host" || lc == "x-real-ip" || lc == "x-http-method" || lc == "x-method" ||
			strings.HasPrefix(lc, "x-client-ip") || lc == "x-request-id" ||
			strings.HasPrefix(lc, "x-envoy-") || strings.HasPrefix(lc, "x-amz-") || lc == "x-cluster-client-ip" ||
			(strings.HasPrefix(lc, "x-goog-") && lc != "x-goog-api-key") || strings.Contains(lc, "csrf") {
			return AuthSlot{}, errBadAuthStyle
		}
		return AuthSlot{Kind: "header", Name: ck}, nil
	case "query":
		return AuthSlot{Kind: "query", Name: name}, nil
	}
	return AuthSlot{}, errBadAuthStyle
}
