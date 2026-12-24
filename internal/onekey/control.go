package onekey

// Control API + local dashboard, served by `1key run` on 127.0.0.1 at a random
// port. Two ways in:
//
//   - CLI: "Authorization: Bearer <control token>" (token in run.json, 0600).
//   - Browser: a one-time login link (/login?t=<token>, single use) sets an
//     HttpOnly SameSite=Strict session cookie; every /api call must also send
//     the per-session CSRF token in X-1Key-CSRF, and any Origin header must be
//     this server's own origin.
//
// Every request must carry a loopback Host header with this server's port
// (DNS-rebinding defence). Assets are embedded: no CDN, web fonts or analytics.
// Real keys are write-only: no endpoint returns a key.

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"1api.local/core/internal/gateway"
	"1api.local/core/internal/redaction"
)

//go:embed ui/index.html ui/app.js ui/app.css ui/font.woff2 ui/icon.png
var uiFS embed.FS

const (
	sessionCookie = "1key_session"
	csrfHeader    = "X-1Key-CSRF"
	maxAPIBody    = 64 << 10
	sessionTTL    = 12 * time.Hour
)

// Version is the 1Key version string.
const Version = "0.1.5"

// ControlServer serves the control API and dashboard.
type ControlServer struct {
	svcp         atomic.Pointer[Service] // nil until 1Key is set up
	damaged      atomic.Bool             // what is saved cannot be opened
	app          AppOptions
	setupMu      sync.Mutex
	proxyPort    int
	controlToken string

	// prefix is a random path ("/s/<random>/") the browser dashboard lives
	// under. The session cookie is scoped to it, so other servers on
	// 127.0.0.1 (cookies are not port-isolated) never receive it.
	prefix string

	// Passphrase guessing throttle: one verification at
	// a time, and an exponentially growing wait after each failure.
	passMu      sync.Mutex
	passFails   int
	passBlocked time.Time

	mu          sync.Mutex
	port        int
	loginToken  string // one-time; cleared on use
	loginWindow bool   // loginToken is for the app's own window
	sessions    map[string]session
	challenges  map[string]challenge // one-time, for sealed calls
	now         func() time.Time
}

type session struct {
	expires time.Time
	// window: the app's own window, reached over a private pipe. It is open
	// without a new passphrase while the lock count + 1 equals opened.
	window bool
	opened uint64
	pages  []pageKeys // newest last, at most maxPages
}

// pageKeys belong to one load of the dashboard page. A new load always gets
// new ones, so whoever fetches the page later cannot read what an already
// open tab sends, or answer it (channel.go).
type pageKeys struct {
	csrf string
	seal []byte
	// opened is the lock count + 1 when the passphrase was entered in this
	// page; the page can do nothing before that, or after the next lock.
	opened uint64
}

const maxPages = 32

// NewControlServer creates a control server. SetPort must be called with the
// bound port before serving.
func NewControlServer(svc *Service, proxyPort int, controlToken string) *ControlServer {
	c := &ControlServer{proxyPort: proxyPort, controlToken: controlToken, sessions: map[string]session{}, now: time.Now,
		prefix: "/s/" + RandomToken()[:32] + "/"}
	if svc != nil {
		c.svcp.Store(svc)
	}
	return c
}

// SetPort records the listener port used for Host/Origin checks.
func (c *ControlServer) SetPort(p int) { c.mu.Lock(); c.port = p; c.mu.Unlock() }

// NewLoginURL mints a fresh one-time dashboard login URL (invalidating any
// earlier unused one).
func (c *ControlServer) NewLoginURL() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.loginToken, c.loginWindow = RandomToken(), false
	return "http://127.0.0.1:" + strconv.Itoa(c.port) + "/login?t=" + c.loginToken
}

// NewWindowURL is a login URL for a page with the rights of the app's own
// window (window.go), over HTTP. The app itself does not use it: only its
// tests do, to have a page they can reach.
func (c *ControlServer) NewWindowURL() string {
	u := c.NewLoginURL()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.loginWindow = true
	return u
}

// openCount is what an open page or window remembers; 0 when 1Key is locked.
func (c *ControlServer) openCount() uint64 {
	if s := c.service(); s != nil {
		if n := s.lockCount.Load() + 1; !s.Locked() {
			return n
		}
	}
	return 0
}

func (c *ControlServer) origin() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return "http://127.0.0.1:" + strconv.Itoa(c.port)
}

func secHeaders(h http.Header) {
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	b, _ := json.Marshal(v)
	// Not run through the log scrubber: that is made for short log lines, and
	// an agent could learn from what it removes which passwords are saved.
	// No answer is built from a secret; what comes from a website or an API is
	// cleaned of the one item it was made with, where it comes in.
	_, _ = w.Write(b)
}

func apiError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (c *ControlServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	secHeaders(w.Header())
	c.mu.Lock()
	port := c.port
	c.mu.Unlock()
	if !gateway.IsLoopbackHostHeader(r.Host, port) {
		apiError(w, http.StatusMisdirectedRequest, "1Key only answers on 127.0.0.1 at its own port")
		return
	}
	switch p := r.URL.Path; {
	case p == "/login":
		c.handleLogin(w, r)
	case p == c.prefix || p == c.prefix+"app.js" || p == c.prefix+"app.css" || p == c.prefix+"font.woff2" || p == c.prefix+"icon.png":
		c.handleAsset(w, r, strings.TrimPrefix(p, c.prefix))
	case strings.HasPrefix(p, c.prefix+"api/"):
		page, ok := c.authorizeSession(w, r)
		if !ok {
			return
		}
		rel := strings.TrimPrefix(p, c.prefix+"api/")
		if rel == "sealed" && r.Method == http.MethodPost {
			ck, _ := r.Cookie(sessionCookie)
			c.handleSealed(w, r.WithContext(context.WithValue(r.Context(), pageRefKey{}, pageRef{ck.Value, page.csrf})), page.seal, callerSealedDashboard)
			return
		}
		c.handleAPI(w, r, rel, callerDashboard)
	case strings.HasPrefix(p, "/api/"):
		if !c.authorizeBearer(w, r) {
			return
		}
		rel := strings.TrimPrefix(p, "/api/")
		if rel == "sealed" && r.Method == http.MethodPost {
			var key []byte
			if s := c.service(); s != nil {
				key = s.channelKey()
			}
			c.handleSealed(w, r, key, callerSealedCLI)
			return
		}
		c.handleAPI(w, r, rel, callerCLI)
	default:
		apiError(w, http.StatusNotFound, "not found")
	}
}

func (c *ControlServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		apiError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	t := r.URL.Query().Get("t")
	opened := c.openCount()
	c.mu.Lock()
	ok := c.loginToken != "" && subtle.ConstantTimeCompare([]byte(t), []byte(c.loginToken)) == 1
	if ok {
		c.loginToken = "" // one-time
	}
	var sid string
	if ok {
		for id, ss := range c.sessions { // prune expired sessions
			if c.now().After(ss.expires) {
				delete(c.sessions, id)
			}
		}
		sid = RandomToken()
		c.sessions[sid] = session{expires: c.now().Add(sessionTTL), window: c.loginWindow}
		if c.loginWindow {
			ss := c.sessions[sid]
			ss.opened = opened
			ss.expires = c.now().AddDate(100, 0, 0) // it may stay open for weeks
			c.sessions[sid] = ss
		}
	}
	c.mu.Unlock()
	if !ok {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, "This 1Key login link is invalid or was already used.\nRun `1key dashboard` to get a fresh link.\n")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: sid, Path: c.prefix, HttpOnly: true, SameSite: http.SameSiteStrictMode}) // no MaxAge: never saved to disk
	http.Redirect(w, r, c.prefix, http.StatusSeeOther)
}

// addPage remembers the keys of a page just loaded in r's session.
func (c *ControlServer) addPage(r *http.Request, pk pageKeys) bool {
	ck, err := r.Cookie(sessionCookie)
	return err == nil && c.addPageTo(ck.Value, pk)
}

func (c *ControlServer) addPageTo(sid string, pk pageKeys) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	ss, ok := c.sessions[sid]
	if !ok {
		return false
	}
	pk.opened = ss.opened
	pages := append(append([]pageKeys(nil), ss.pages...), pk)
	if len(pages) > maxPages {
		pages = pages[len(pages)-maxPages:]
	}
	ss.pages = pages
	c.sessions[sid] = ss
	return true
}

func (c *ControlServer) sessionFor(r *http.Request) (session, bool) {
	ck, err := r.Cookie(sessionCookie)
	if err != nil || ck.Value == "" {
		return session{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.sessions[ck.Value]
	if !ok || c.now().After(s.expires) {
		delete(c.sessions, ck.Value)
		return session{}, false
	}
	return s, true
}

func (c *ControlServer) handleAsset(w http.ResponseWriter, r *http.Request, rel string) {
	if r.Method != http.MethodGet {
		apiError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if _, ok := c.sessionFor(r); !ok {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, "Open the dashboard with the one-time link printed by `1key run` or `1key dashboard`.\n")
		return
	}
	name, ctype := assetFile(rel)
	b, err := uiFS.ReadFile(name)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "asset missing")
		return
	}
	if name == "ui/index.html" {
		pk := pageKeys{csrf: RandomToken(), seal: make([]byte, 32)}
		if _, err := rand.Read(pk.seal); err != nil || !c.addPage(r, pk) {
			apiError(w, http.StatusInternalServerError, "could not open the dashboard; try again")
			return
		}
		b = []byte(strings.Replace(string(b), "{{CSRF}}", pk.csrf, 1))
		b = []byte(strings.NewReplacer("{{SEAL}}", hex.EncodeToString(pk.seal), "{{WINDOW}}", "").Replace(string(b)))
	}
	w.Header().Set("Content-Type", ctype)
	_, _ = w.Write(b)
}

// assetFile is the embedded file for one of the page's addresses.
func assetFile(rel string) (name, ctype string) {
	switch rel {
	case "app.js":
		return "ui/app.js", "text/javascript; charset=utf-8"
	case "app.css":
		return "ui/app.css", "text/css; charset=utf-8"
	case "font.woff2":
		return "ui/font.woff2", "font/woff2"
	case "icon.png":
		return "ui/icon.png", "image/png"
	}
	return "ui/index.html", "text/html; charset=utf-8"
}

// authorizeBearer admits the local CLI (control token from run.json). A
// request carrying an Origin (i.e. from a browser) is refused.
func (c *ControlServer) authorizeBearer(w http.ResponseWriter, r *http.Request) bool {
	auth := r.Header.Get("Authorization")
	tok := strings.TrimPrefix(auth, "Bearer ")
	if auth != "" && tok != auth && subtle.ConstantTimeCompare([]byte(tok), []byte(c.controlToken)) == 1 && r.Header.Get("Origin") == "" {
		return true
	}
	apiError(w, http.StatusUnauthorized, "missing or invalid control token")
	return false
}

// authorizeSession admits the browser dashboard: session cookie (scoped to
// the random prefix) + per-page CSRF header + same Origin only.
func (c *ControlServer) authorizeSession(w http.ResponseWriter, r *http.Request) (pageKeys, bool) {
	if o := r.Header.Get("Origin"); o != "" && o != c.origin() {
		apiError(w, http.StatusForbidden, "cross-origin request refused")
		return pageKeys{}, false
	}
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		apiError(w, http.StatusForbidden, "cross-site request refused")
		return pageKeys{}, false
	}
	sess, ok := c.sessionFor(r)
	if !ok {
		apiError(w, http.StatusUnauthorized, "not signed in: open the link printed by `1key dashboard`")
		return pageKeys{}, false
	}
	for _, p := range sess.pages {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get(csrfHeader)), []byte(p.csrf)) == 1 {
			return p, true
		}
	}
	apiError(w, http.StatusForbidden, "missing or wrong CSRF token; reload the dashboard")
	return pageKeys{}, false
}

func decodeBody(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxAPIBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errors.New("request body is not valid JSON for this endpoint")
	}
	return nil
}

// checkPassphrase verifies the passphrase for destructive operations
// (remove, rotate, import) so a same-user process holding the control token
// or a dashboard session cannot destroy keys. It wipes it after.
func (c *ControlServer) checkPassphrase(ctx context.Context, s *Service, pass *string) error {
	if c.pageOpen(ctx, s) {
		*pass = ""
		return nil // entered in this very page since the last lock
	}
	b := []byte(*pass)
	*pass = ""
	defer redaction.Wipe(b)
	if len(b) == 0 {
		return errors.New("this action needs your 1Key passphrase")
	}
	return c.throttled(ctx, s, func() error { return s.VerifyPassphrase(ctx, b) })
}

// ErrTooManyAttempts is returned while the passphrase throttle is active.
var ErrTooManyAttempts = errors.New("too many wrong passphrases; wait a little and try again")

// throttled runs a passphrase check under the guessing throttle and audits
// failures.
func (c *ControlServer) throttled(ctx context.Context, s *Service, check func() error) error {
	c.passMu.Lock()
	defer c.passMu.Unlock()
	if c.now().Before(c.passBlocked) {
		return ErrTooManyAttempts
	}
	err := check()
	if errors.Is(err, ErrWrongPassphrase) {
		c.passFails++
		wait := 250 * time.Millisecond << min(c.passFails, 7) // 0.5s .. 32s
		c.passBlocked = c.now().Add(wait)
		s.AuditEvent(ctx, "onekey.passphrase_failed", map[string]any{"failures": c.passFails})
		return err
	}
	if err == nil {
		c.passFails = 0
	}
	return err
}

// peerOf describes the control connection r arrived on.
func peerOf(r *http.Request) gateway.Peer {
	p := gateway.Peer{Remote: r.RemoteAddr}
	if la, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		p.Local = la.String()
	}
	return p
}

// statusFor maps service errors to HTTP status codes.
func statusFor(err error) int {
	switch {
	case errors.Is(err, ErrLocked), errors.Is(err, errAgentLocked):
		return http.StatusLocked
	case errors.Is(err, ErrKeyNotFound), errors.Is(err, ErrPlaceholderUnknown), errors.Is(err, ErrRunUnknown), errors.Is(err, ErrNoItem), errors.Is(err, ErrNoAgent):
		return http.StatusNotFound
	case errors.Is(err, ErrKeyExists):
		return http.StatusConflict
	case errors.Is(err, ErrWrongPassphrase):
		return http.StatusUnauthorized
	case errors.Is(err, ErrTooManyAttempts):
		return http.StatusTooManyRequests
	case errors.Is(err, ErrInternal):
		return http.StatusInternalServerError
	default:
		return http.StatusBadRequest
	}
}

type addKeyBody struct {
	Name     string `json:"name"`
	Provider string `json:"provider"`
	Host     string `json:"host,omitempty"`
	Auth     string `json:"auth,omitempty"`
	Username string `json:"username,omitempty"`
	Secret   string `json:"secret"`
	// Passphrase is required from the dashboard; the CLI proved it already.
	Passphrase string `json:"passphrase,omitempty"`
}

type useBody struct {
	Project    string   `json:"project"`
	Keys       []string `json:"keys,omitempty"`
	TTLSeconds int64    `json:"ttl_seconds,omitempty"`
}

// apiCaller says how a request was authenticated.
type apiCaller int

const (
	callerDashboard       apiCaller = iota // signed-in browser session
	callerSealedDashboard                  // same, sealed with that page's own key
	callerCLI                              // control token from run.json only
	callerSealedCLI                        // proved it knows the passphrase (channel.go)
)

func (a apiCaller) sealed() bool { return a == callerSealedDashboard || a == callerSealedCLI }

func (c *ControlServer) handleAPI(w http.ResponseWriter, r *http.Request, path string, from apiCaller) {
	isCLI := from == callerCLI || from == callerSealedCLI
	if !from.sealed() && needsSealing(r.Method, path) {
		apiError(w, http.StatusForbidden, errNeedSealed.Error())
		return
	}
	s := c.service()
	if c.handleApp(w, r, path, from, s) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	parts := strings.Split(path, "/")
	get, post := r.Method == http.MethodGet, r.Method == http.MethodPost
	fail := func(err error) { apiError(w, statusFor(err), err.Error()) }
	switch {
	case path == "challenge" && post && !from.sealed():
		var key []byte
		if from == callerCLI && s != nil {
			key = s.channelKey()
		}
		id, hello, err := c.newChallenge(key)
		if err != nil {
			fail(ErrInternal)
			return
		}
		writeJSON(w, 200, challengeReply{Challenge: id, Hello: hello})
	case path == "status" && get:
		st, err := s.Status(ctx)
		if err != nil {
			fail(err)
			return
		}
		writeJSON(w, 200, map[string]any{"status": st, "proxy_addr": "127.0.0.1:" + strconv.Itoa(c.proxyPort), "version": Version})
	case path == "keys" && get:
		ks, err := s.ListKeys(ctx)
		if err != nil {
			fail(err)
			return
		}
		writeJSON(w, 200, ks)
	case path == "keys" && post:
		var b addKeyBody
		if err := decodeBody(r, &b); err != nil {
			fail(err)
			return
		}
		if from != callerSealedCLI {
			if err := c.checkPassphrase(ctx, s, &b.Passphrase); err != nil {
				fail(err)
				return
			}
		}
		secret := []byte(b.Secret)
		b.Secret = ""
		k, err := s.AddKey(ctx, AddKeyRequest{Name: b.Name, Provider: b.Provider, Host: b.Host, Auth: b.Auth, Username: b.Username, Secret: secret})
		if err != nil {
			fail(err)
			return
		}
		writeJSON(w, 201, k)
	case len(parts) == 3 && parts[0] == "keys" && post:
		name := parts[1]
		var err error
		switch parts[2] {
		case "rotate":
			var b struct {
				Secret     string `json:"secret"`
				Passphrase string `json:"passphrase"`
				Host       string `json:"host"` // destination the user was shown
				// Only from the window, which has fields for them (EditKey).
				Username *string `json:"username"`
				Auth     string  `json:"auth"`
			}
			if err = decodeBody(r, &b); err == nil {
				if err = c.checkPassphrase(ctx, s, &b.Passphrase); err == nil {
					secret := []byte(b.Secret)
					b.Secret = ""
					if b.Username != nil || b.Auth != "" {
						e := KeyEdit{Auth: b.Auth, Secret: secret}
						if b.Username != nil {
							e.Username = *b.Username
						}
						err = s.EditKey(ctx, name, b.Host, e)
					} else {
						err = s.RotateKey(ctx, name, b.Host, secret)
					}
				}
			}
		case "revoke":
			// Emergency action: no passphrase needed.
			err = s.RevokeKey(ctx, name)
		case "remove":
			var b struct {
				Passphrase string `json:"passphrase"`
			}
			if err = decodeBody(r, &b); err == nil {
				if err = c.checkPassphrase(ctx, s, &b.Passphrase); err == nil {
					err = s.RemoveKey(ctx, name)
				}
			}
		default:
			apiError(w, 404, "not found")
			return
		}
		if err != nil {
			fail(err)
			return
		}
		writeJSON(w, 200, map[string]string{"ok": parts[2]})
	case path == "placeholders" && get:
		ps, err := s.ListPlaceholders(ctx)
		if err != nil {
			fail(err)
			return
		}
		writeJSON(w, 200, ps)
	case len(parts) == 3 && parts[0] == "placeholders" && parts[2] == "revoke" && post:
		if err := s.RevokePlaceholder(ctx, parts[1]); err != nil {
			fail(err)
			return
		}
		writeJSON(w, 200, map[string]string{"ok": "revoked"})
	case path == "use" && post:
		var b useBody
		if err := decodeBody(r, &b); err != nil {
			fail(err)
			return
		}
		// Bound before converting: a huge value would overflow into "never".
		if b.TTLSeconds < 0 || b.TTLSeconds > int64(MaxPlaceholderTTL/time.Second) {
			apiError(w, http.StatusBadRequest, "ttl_seconds must be between 0 (default 12h) and 7 days")
			return
		}
		res, err := s.UseProject(ctx, b.Project, b.Keys, time.Duration(b.TTLSeconds)*time.Second, c.proxyPort)
		if err != nil {
			fail(err)
			return
		}
		writeJSON(w, 200, res)
	case path == "runs" && get:
		s.PruneRuns(ctx)
		writeJSON(w, 200, s.ListRuns())
	case path == "runs" && post:
		// Strict mode: only the CLI (`1key exec`). The run is bound to the
		// process that opened THIS connection, as the OS reports it.
		if !isCLI {
			apiError(w, 403, "run keys are started by `1key exec`, not the dashboard")
			return
		}
		var b struct {
			Keys        []string `json:"keys,omitempty"`
			TTLSeconds  int64    `json:"ttl_seconds,omitempty"`
			MaxRequests int64    `json:"max_requests,omitempty"`
			PerMinute   int      `json:"per_minute,omitempty"`
			Label       string   `json:"label,omitempty"`
		}
		if err := decodeBody(r, &b); err != nil {
			fail(err)
			return
		}
		if b.TTLSeconds < 0 || b.TTLSeconds > int64(MaxRunTTL/time.Second) {
			apiError(w, http.StatusBadRequest, "ttl_seconds must be between 0 (default 12h) and 7 days")
			return
		}
		res, err := s.StartRun(ctx, peerOf(r), RunRequest{Keys: b.Keys, TTL: time.Duration(b.TTLSeconds) * time.Second,
			MaxRequests: b.MaxRequests, PerMinute: b.PerMinute, Label: b.Label}, c.proxyPort)
		if err != nil {
			fail(err)
			return
		}
		writeJSON(w, 201, res)
	case len(parts) == 3 && parts[0] == "runs" && parts[2] == "end" && post && isCLI:
		if err := s.EndRun(ctx, peerOf(r), parts[1]); err != nil {
			fail(err)
			return
		}
		writeJSON(w, 200, map[string]string{"ok": "ended"})
	case len(parts) == 3 && parts[0] == "runs" && parts[2] == "revoke" && post:
		if err := s.EndRunByUser(ctx, parts[1]); err != nil {
			fail(err)
			return
		}
		writeJSON(w, 200, map[string]string{"ok": "revoked"})
	case path == "import" && post:
		var b struct {
			Project    string `json:"project"`
			Apply      bool   `json:"apply"`
			Passphrase string `json:"passphrase,omitempty"`
		}
		if err := decodeBody(r, &b); err != nil {
			fail(err)
			return
		}
		if b.Apply {
			if err := c.checkPassphrase(ctx, s, &b.Passphrase); err != nil {
				fail(err)
				return
			}
		}
		res, err := s.ImportProjectKeys(ctx, b.Project, c.proxyPort, b.Apply)
		if err != nil {
			fail(err)
			return
		}
		writeJSON(w, 200, res)
	case path == "audit" && get:
		n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		es, err := s.Audit(ctx, n)
		if err != nil {
			fail(err)
			return
		}
		writeJSON(w, 200, es)
	case path == "audit/verify" && post:
		n, err := s.VerifyAudit(ctx)
		if err != nil {
			fail(err)
			return
		}
		writeJSON(w, 200, map[string]int{"rows_verified": n})
	case path == "lock" && post:
		s.Lock()
		writeJSON(w, 200, map[string]bool{"locked": true})
	case path == "unlock" && post:
		var b struct {
			Passphrase string `json:"passphrase"`
		}
		if err := decodeBody(r, &b); err != nil {
			fail(err)
			return
		}
		pass := []byte(b.Passphrase)
		b.Passphrase = ""
		err := c.throttled(ctx, s, func() error { return s.Unlock(ctx, pass) })
		redaction.Wipe(pass)
		if err != nil {
			fail(err)
			return
		}
		writeJSON(w, 200, map[string]bool{"locked": false})
	case path == "logout" && post && from == callerDashboard:
		if ck, err := r.Cookie(sessionCookie); err == nil {
			c.mu.Lock()
			delete(c.sessions, ck.Value)
			c.mu.Unlock()
		}
		http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: c.prefix, MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		writeJSON(w, 200, map[string]bool{"signed_out": true})
	case path == "dashboard-link" && post:
		// CLI-only (bearer): mint a fresh one-time login link.
		if !isCLI {
			apiError(w, 403, "only the CLI can mint login links")
			return
		}
		writeJSON(w, 200, map[string]string{"url": c.NewLoginURL()})
	default:
		apiError(w, http.StatusNotFound, "unknown API endpoint")
	}
}
