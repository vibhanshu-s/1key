package onekey

// API used by the 1Key window and by `1key mcp`.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"1api.local/core/internal/gateway"
	"1api.local/core/internal/redaction"
)

const (
	maxAgentReply = 1 << 20
	agentCallMax  = 110 * time.Second
)

var errNeedPassphrase = errors.New("enter your passphrase first")

// AppOptions connects the control server to the app around it.
type AppOptions struct {
	// Setup makes a new 1Key, Restore one from a backup file. With replace,
	// one that is already there (locked or damaged) is set aside.
	Setup   func(ctx context.Context, passphrase []byte, replace bool) (*Service, error)
	Restore func(ctx context.Context, data, passphrase []byte, replace bool) (*Service, error)
	// BackupDir is where backups are saved, ShowBackups opens that folder.
	BackupDir   func() (string, error)
	ShowBackups func(dir string) error
	// Show brings the 1Key window to the front, opening it if needed.
	Show func()
	// Quit ends 1Key.
	Quit func()
	// Home is the user's home folder, for the settings of coding agents.
	Home func() (string, error)
	// AgentProxy forwards agents' API requests (Service.AgentResolver).
	AgentProxy http.Handler
	// Copy puts text into the clipboard (CopyPrivately), Holds is ClipboardHolds.
	Copy  func(text string, keep time.Duration) error
	Holds func(text string, clear bool) (bool, error)
	// Exe is this program, for the agents' MCP settings.
	Exe string
	// StartProject starts a saved project in a terminal window of its own,
	// through `1key exec --ask`; PickFolder lets the user choose a folder and
	// returns nothing if they do not. Both are nil where there is no window.
	StartProject func(p Project) error
	PickFolder   func() (string, error)
	// Updates finds new versions, and Restart ends 1Key and starts the given
	// program in its place. Updates is nil where 1Key cannot update itself.
	Updates *Updater
	Restart func(exe string)
	// Terminal: there is no 1Key window (docs/LINUX.md). `1key allow` answers
	// agents' questions, and websites cannot be opened.
	Terminal bool
}

// clipboardKeeps is how long something copied in 1Key stays in the clipboard.
const clipboardKeeps = time.Minute

// SetApp must be called before serving.
func (c *ControlServer) SetApp(o AppOptions) { c.app = o }

// SetService puts s in place of the current service. Every page must ask for
// the passphrase again: having opened another 1Key says nothing about this one.
func (c *ControlServer) SetService(s *Service) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, x := range c.sessions {
		for i := range x.pages {
			x.pages[i].opened = 0
		}
		x.opened = 0
		c.sessions[id] = x
	}
	c.svcp.Store(s)
	c.damaged.Store(false)
}

// SetDamaged says that what is saved here cannot be opened. The window then
// offers to restore a backup or start again.
func (c *ControlServer) SetDamaged() { c.svcp.Store(nil); c.damaged.Store(true) }

// mayReplace is the rule for setup and restore: never over an open 1Key, and
// over a locked or damaged one only when the user chose that on purpose.
func (c *ControlServer) mayReplace(replace bool) bool {
	s := c.service()
	return s == nil && !c.damaged.Load() || replace && (s == nil || s.Locked())
}

// service is the 1Key in use, or nil. A setup or restore can replace it at any
// moment, so each call loads it once and keeps to that one.
func (c *ControlServer) service() *Service { return c.svcp.Load() }

type pageRefKey struct{}

type pageRef struct{ sid, csrf string }

// pageOpen reports whether the passphrase was entered in the page that sent
// ctx's request, since 1Key was last locked.
func (c *ControlServer) pageOpen(ctx context.Context, s *Service) bool {
	ref, ok := ctx.Value(pageRefKey{}).(pageRef)
	if !ok || s == nil || s.Locked() {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, p := range c.sessions[ref.sid].pages {
		if p.csrf == ref.csrf {
			return p.opened == s.lockCount.Load()+1
		}
	}
	return false
}

func (c *ControlServer) markPageOpen(ctx context.Context, s *Service) {
	ref, _ := ctx.Value(pageRefKey{}).(pageRef)
	c.mu.Lock()
	defer c.mu.Unlock()
	pages := c.sessions[ref.sid].pages
	for i := range pages {
		if pages[i].csrf == ref.csrf {
			pages[i].opened = s.lockCount.Load() + 1
			if ss := c.sessions[ref.sid]; ss.window { // also after a reload
				ss.opened = pages[i].opened
				c.sessions[ref.sid] = ss
			}
		}
	}
}

// openPassphrase unlocks 1Key, or checks the passphrase if it is unlocked.
func (c *ControlServer) openPassphrase(ctx context.Context, s *Service, pass []byte) error {
	return c.throttled(ctx, s, func() error {
		if s.Locked() {
			err := s.Unlock(ctx, pass)
			if errors.Is(err, ErrDamaged) {
				c.damaged.Store(true)
			}
			return err
		}
		return s.VerifyPassphrase(ctx, pass)
	})
}

// handleApp serves the paths below; it reports false for any other.
func (c *ControlServer) handleApp(w http.ResponseWriter, r *http.Request, path string, from apiCaller, s *Service) bool {
	ctx := r.Context()
	post, get := r.Method == http.MethodPost, r.Method == http.MethodGet
	fail := func(err error) { apiError(w, statusFor(err), err.Error()) }
	page := from == callerSealedDashboard
	switch {
	case from == callerDashboard:
		if path == "challenge" || path == "logout" {
			return false
		}
		apiError(w, http.StatusForbidden, errNeedSealed.Error())
		return true
	case path == "show" && post && from == callerCLI:
		if c.app.Show != nil {
			go c.app.Show()
		}
		writeJSON(w, 200, map[string]bool{"ok": c.app.Show != nil})
		return true
	case page && path == "state" && get:
		out := map[string]any{"setup": s == nil && !c.damaged.Load(), "damaged": c.damaged.Load(), "open": false, "version": Version}
		if c.pageOpen(ctx, s) {
			if r.URL.Query().Get("active") == "1" { // the user is at the window
				s.Touch()
			}
			as, qs := s.Agents(ctx)
			out["open"], out["agents"], out["asks"], out["exe"] = true, as, qs, c.app.Exe
			if u := c.app.Updates.State(); u != nil {
				out["update"] = u
			}
		}
		writeJSON(w, 200, out)
		return true
	case page && path == "restore" && post:
		var b struct {
			Data       []byte `json:"data"`
			Passphrase string `json:"passphrase"`
			Replace    bool   `json:"replace"`
		}
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			fail(ErrNotBackup)
			return true
		}
		pass := []byte(b.Passphrase)
		b.Passphrase = ""
		defer redaction.Wipe(pass)
		c.setupMu.Lock()
		defer c.setupMu.Unlock()
		if !c.mayReplace(b.Replace) || c.app.Restore == nil {
			fail(ErrAlreadyInitialized)
			return true
		}
		s, err := c.app.Restore(ctx, b.Data, pass, b.Replace)
		if err != nil {
			fail(err)
			return true
		}
		c.SetService(s)
		c.markPageOpen(ctx, s)
		writeJSON(w, 200, map[string]bool{"open": true, "log_altered": s.LogAltered()})
		return true
	case page && (path == "setup" || path == "open") && post:
		var b struct {
			Passphrase string `json:"passphrase"`
			Replace    bool   `json:"replace"`
		}
		if err := decodeBody(r, &b); err != nil {
			fail(err)
			return true
		}
		pass := []byte(b.Passphrase)
		b.Passphrase = ""
		defer redaction.Wipe(pass)
		if path == "setup" {
			c.setupMu.Lock()
			defer c.setupMu.Unlock()
			if !c.mayReplace(b.Replace) || c.app.Setup == nil {
				fail(ErrAlreadyInitialized)
				return true
			}
			n, err := c.app.Setup(ctx, pass, b.Replace)
			if err != nil {
				fail(err)
				return true
			}
			c.SetService(n)
			s = n
		} else if s == nil {
			fail(ErrNotInitialized)
			return true
		} else if err := c.openPassphrase(ctx, s, pass); err != nil {
			fail(err)
			return true
		}
		c.markPageOpen(ctx, s)
		writeJSON(w, 200, map[string]bool{"open": true})
		return true
	case page && path == "recover" && post:
		var b struct {
			Code string `json:"code"`
			New  string `json:"new"`
		}
		if err := decodeBody(r, &b); err != nil {
			fail(err)
			return true
		}
		next := []byte(b.New)
		b.New = ""
		defer redaction.Wipe(next)
		if s == nil {
			fail(ErrNotInitialized)
			return true
		}
		if err := c.throttled(ctx, s, func() error { return s.OpenWithCode(ctx, b.Code, next) }); err != nil {
			fail(err)
			return true
		}
		c.markPageOpen(ctx, s)
		writeJSON(w, 200, map[string]bool{"open": true})
		return true
	case page && path == "quit" && post:
		if c.app.Quit == nil {
			fail(ErrInternal)
			return true
		}
		writeJSON(w, 200, map[string]string{"ok": "quitting"})
		time.AfterFunc(300*time.Millisecond, c.app.Quit) // after this answer
		return true
	}
	if path == "challenge" {
		return false
	}
	if s == nil {
		fail(ErrNotInitialized)
		return true
	}
	if page && !c.pageOpen(ctx, s) {
		apiError(w, http.StatusUnauthorized, errNeedPassphrase.Error())
		return true
	}
	if page && post {
		s.Touch()
	}
	parts := strings.Split(path, "/")
	switch {
	case path == "guess" && post && from.sealed():
		var b struct {
			Link string `json:"link"`
		}
		if err := decodeBody(r, &b); err != nil {
			fail(err)
			return true
		}
		g, err := GuessSite(b.Link)
		if err != nil {
			fail(err)
			return true
		}
		writeJSON(w, 200, g)
	case page && path == "settings" && get:
		cfg, err := LoadConfig(s.DataDir())
		if err != nil {
			fail(err)
			return true
		}
		out := map[string]any{"lock_minutes": max(-1, cfg.LockMinutes), "codes_made": s.CodesMade(), "last_backup": cfg.LastBackup, "backup_dir": "", "large": cfg.LastBackupSize > maxBackupFile/2, "can_update": c.app.Updates != nil, "updates": cfg.Updates}
		if c.app.BackupDir != nil {
			if dir, err := c.app.BackupDir(); err == nil {
				out["backup_dir"] = dir
			}
		}
		writeJSON(w, 200, out)
	case page && path == "settings" && post:
		var b struct {
			LockMinutes int `json:"lock_minutes"`
		}
		err := decodeBody(r, &b)
		if err == nil && (b.LockMinutes < -1 || b.LockMinutes > 24*60) {
			err = errors.New("choose a time of at most 24 hours")
		}
		if err == nil {
			err = c.changeConfig(s, func(cfg *Config) { cfg.LockMinutes = b.LockMinutes })
		}
		if err != nil {
			fail(err)
			return true
		}
		writeJSON(w, 200, map[string]string{"ok": "saved"})
	case page && parts[0] == "updates" && len(parts) == 2 && post && c.app.Updates != nil:
		out, err := c.handleUpdates(ctx, s, parts[1])
		if err != nil {
			fail(err)
			return true
		}
		writeJSON(w, 200, out)
	case page && strings.HasPrefix(path, "clipboard/") && post:
		// Secrets go into the clipboard through 1Key and not the page, whose
		// text Windows would keep in its history and copy to other devices.
		var b struct {
			Text string `json:"text"`
		}
		if err := decodeBody(r, &b); err != nil {
			fail(err)
			return true
		}
		if c.app.Copy == nil || c.app.Holds == nil {
			fail(ErrInternal)
			return true
		}
		holds, err := false, error(nil)
		switch parts[1] {
		case "copy":
			err = c.app.Copy(b.Text, clipboardKeeps)
		case "holds", "clear":
			holds, err = c.app.Holds(b.Text, parts[1] == "clear")
		default:
			return false
		}
		b.Text = ""
		if err != nil {
			apiError(w, http.StatusConflict, err.Error())
			return true
		}
		writeJSON(w, 200, map[string]bool{"holds": holds})
	case page && path == "codes" && post:
		var b struct {
			Passphrase string `json:"passphrase"`
		}
		if err := decodeBody(r, &b); err != nil {
			fail(err)
			return true
		}
		pass := []byte(b.Passphrase)
		b.Passphrase = ""
		defer redaction.Wipe(pass)
		var codes []string
		if err := c.throttled(ctx, s, func() (err error) { codes, err = s.NewCodes(ctx, pass); return err }); err != nil {
			fail(err)
			return true
		}
		writeJSON(w, 200, map[string]any{"codes": codes})
	case page && parts[0] == "clients" && (len(parts) == 1 && get || len(parts) == 3 && post && (parts[2] == "on" || parts[2] == "off")):
		if c.app.Home == nil {
			fail(ErrInternal)
			return true
		}
		home, err := c.app.Home()
		if err == nil && len(parts) == 3 {
			if err = ConnectAgent(home, c.app.Exe, parts[1], parts[2] == "on"); err == nil {
				s.AuditEvent(ctx, "onekey.client_"+parts[2], map[string]any{"client": parts[1]})
			}
		}
		if err != nil {
			fail(err)
			return true
		}
		writeJSON(w, 200, CodingAgents(home, c.app.Exe))
	case page && path == "backup" && post:
		var b struct {
			Passphrase string `json:"passphrase"`
		}
		if err := decodeBody(r, &b); err != nil {
			fail(err)
			return true
		}
		pass := []byte(b.Passphrase)
		b.Passphrase = ""
		defer redaction.Wipe(pass)
		if c.app.BackupDir == nil {
			fail(ErrInternal)
			return true
		}
		dir, err := c.app.BackupDir()
		if err != nil {
			fail(ErrBackupWrite)
			return true
		}
		var file string
		var logOK bool
		err = c.throttled(ctx, s, func() (err error) { file, logOK, err = s.Backup(ctx, dir, pass); return err })
		if err != nil {
			fail(err)
			return true
		}
		// The backup is made, whether or not its date can be noted.
		if err := c.changeConfig(s, func(cfg *Config) {
			cfg.LastBackup = s.now().UTC()
			if st, err := os.Stat(file); err == nil {
				cfg.LastBackupSize = st.Size()
			}
		}); err != nil {
			s.log.Warn("onekey.backup_date_not_saved")
		}
		writeJSON(w, 200, map[string]any{"file": file, "log_altered": !logOK})
	case page && path == "backup/show" && post:
		dir, err := "", ErrInternal
		if c.app.BackupDir != nil && c.app.ShowBackups != nil {
			if dir, err = c.app.BackupDir(); err == nil {
				err = c.app.ShowBackups(dir)
			}
		}
		if err != nil {
			fail(errors.New("the folder could not be opened"))
			return true
		}
		writeJSON(w, 200, map[string]string{"ok": "shown"})
	case page && path == "passphrase" && post:
		var b struct {
			Old string `json:"old"`
			New string `json:"new"`
		}
		if err := decodeBody(r, &b); err != nil {
			fail(err)
			return true
		}
		old, next := []byte(b.Old), []byte(b.New)
		b.Old, b.New = "", ""
		defer redaction.Wipe(old)
		defer redaction.Wipe(next)
		err := c.throttled(ctx, s, func() error { return s.ChangePassphrase(ctx, old, next) })
		if errors.Is(err, ErrPassphraseSet) { // it is changed: never call that a failure
			writeJSON(w, 200, map[string]any{"ok": "changed", "locked": true, "note": err.Error()})
			return true
		}
		if err != nil {
			fail(err)
			return true
		}
		c.markPageOpen(ctx, s)
		writeJSON(w, 200, map[string]string{"ok": "changed"})
	case path == "logins" && post, len(parts) == 3 && parts[0] == "logins" && parts[2] == "edit" && post:
		var b struct {
			Name     string `json:"name"`
			Link     string `json:"link"`
			Host     string `json:"host"`
			Username string `json:"username"`
			Email    string `json:"email"`
			Password string `json:"password"`
		}
		if err := decodeBody(r, &b); err != nil {
			fail(err)
			return true
		}
		var out any = map[string]string{"ok": "saved"}
		in := LoginInput{Email: b.Email, Username: b.Username, Password: b.Password}
		var err error
		if path == "logins" {
			out, err = s.AddLogin(ctx, b.Name, b.Link, in)
		} else {
			err = s.EditLogin(ctx, parts[1], b.Host, in)
		}
		if err != nil {
			fail(err)
			return true
		}
		writeJSON(w, 200, out)
	case c.app.Terminal && !page && path == "asks" && get:
		_, qs := s.Agents(ctx)
		writeJSON(w, 200, qs)
	case (page || c.app.Terminal && from == callerSealedCLI) && len(parts) == 3 && parts[0] == "asks" && (parts[2] == "allow" || parts[2] == "deny") && post:
		var b struct {
			Passphrase string   `json:"passphrase"`
			Also       []string `json:"also"`
			Session    bool     `json:"session"`
		}
		allow := parts[2] == "allow"
		if s.Locked() { // locking ended every question; do not unlock for one
			fail(ErrLocked)
			return true
		}
		if allow {
			if err := decodeBody(r, &b); err != nil {
				fail(err)
				return true
			}
			// Always typed for this answer, even though the page is open.
			pass := []byte(b.Passphrase)
			b.Passphrase = ""
			err := c.openPassphrase(ctx, s, pass)
			redaction.Wipe(pass)
			if err != nil {
				fail(err)
				return true
			}
		}
		if err := s.Decide(ctx, parts[1], Answer{Allow: allow, Also: b.Also, Session: b.Session}); err != nil {
			fail(err)
			return true
		}
		writeJSON(w, 200, map[string]string{"ok": parts[2]})
	case page && len(parts) == 3 && parts[0] == "agents" && parts[2] == "end" && post:
		if err := s.EndAgent(ctx, parts[1]); err != nil {
			fail(err)
			return true
		}
		writeJSON(w, 200, map[string]string{"ok": "ended"})
	case page && len(parts) == 3 && parts[0] == "agents" && parts[2] == "ask-again" && post:
		if err := s.AskAgain(parts[1]); err != nil {
			fail(err)
			return true
		}
		writeJSON(w, 200, map[string]string{"ok": "ask-again"})
	case page && parts[0] == "projects":
		return c.handleProjects(w, r, s, parts)
	case parts[0] == "agent" && len(parts) == 2 && post && from == callerCLI:
		c.handleAgent(w, r, s, parts[1])
	default:
		return false
	}
	return true
}

// changeConfig updates onekey.json.
func (c *ControlServer) changeConfig(s *Service, change func(*Config)) error {
	c.setupMu.Lock()
	defer c.setupMu.Unlock()
	dir := s.DataDir()
	cfg, err := LoadConfig(dir)
	if err != nil {
		return err
	}
	change(&cfg)
	return SaveConfig(dir, cfg)
}

type agentCall struct {
	Agent   string     `json:"agent"`
	Name    string     `json:"name,omitempty"`
	Account string     `json:"account,omitempty"`
	Reason  string     `json:"reason,omitempty"`
	Request APIRequest `json:"request"`
	Page    PageAction `json:"page"`
	Run     RunProject `json:"run"`
}

// APIRequest is one HTTP request an agent wants made with a saved key.
type APIRequest struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"` // path, or full address on the key's own host
	Query   map[string]string `json:"query,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	JSON    json.RawMessage   `json:"json,omitempty"`
	Body    string            `json:"body,omitempty"`
}

// APIReply is the answer with the key removed.
type APIReply struct {
	Status    int               `json:"status"`
	Headers   map[string]string `json:"headers"`
	Body      string            `json:"body"`
	Base64    bool              `json:"base64,omitempty"`    // body is binary
	Truncated bool              `json:"truncated,omitempty"` // longer than 1 MB
	Note      string            `json:"note,omitempty"`      // from 1Key, not from the provider
}

func (c *ControlServer) handleAgent(w http.ResponseWriter, r *http.Request, s *Service, do string) {
	ctx, cancel := context.WithTimeout(r.Context(), agentCallMax)
	defer cancel()
	fail := func(err error) { apiError(w, statusFor(err), err.Error()) }
	var b agentCall
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<20))
	if err := dec.Decode(&b); err != nil {
		fail(errors.New("the request is not valid"))
		return
	}
	if c.app.Terminal && (do == "signin" || do == "page") {
		fail(ErrNoPages) // before the user is asked for something that cannot be done
		return
	}
	peer := peerOf(r)
	var out any
	var err error
	switch do {
	case "connect":
		var id string
		id, err = s.ConnectAgent(ctx, peer, b.Name)
		out = map[string]string{"agent": id}
	case "items":
		out, err = s.AgentItems(ctx, peer, b.Agent)
	case "request":
		out, err = c.agentRequest(ctx, s, peer, b.Agent, b.Account, b.Reason, b.Request)
	case "signin":
		v, note, e := s.AgentSignIn(withWhy(ctx, b.Reason, ""), peer, b.Agent, b.Account)
		out, err = map[string]any{"note": note, "page": v}, e
	case "page":
		out, err = s.AgentPage(ctx, peer, b.Agent, b.Account, b.Page)
	case "project":
		out, err = s.AgentProject(withWhy(ctx, b.Reason, ""), peer, b.Agent, b.Run)
	case "run":
		var p Project
		self, _ := os.Executable()
		out, p, err = s.AgentRun(ctx, peer, b.Agent, b.Run, []string{self, c.app.Exe}, c.proxyPort)
		if err == nil && p.Folder != "" {
			if e := c.changeConfig(s, func(cfg *Config) { cfg.Projects = keepProject(cfg.Projects, p) }); e != nil {
				s.log.Warn("onekey.project_not_listed")
			}
		}
	case "end":
		if _, err = s.agent(peer, b.Agent); err == nil {
			err = s.EndAgent(ctx, b.Agent)
		}
		out = map[string]bool{"ok": true}
	default:
		apiError(w, http.StatusNotFound, "unknown API endpoint")
		return
	}
	if err != nil {
		fail(err)
		return
	}
	writeJSON(w, 200, out)
}

// skippedAgentHeaders are set by 1Key or would be refused by the proxy.
func skippedAgentHeader(h string) bool {
	switch h = http.CanonicalHeaderKey(h); h {
	case "Authorization", "Host", "Origin", "Referer", "Cookie", "Content-Length", "Connection", "Upgrade", "Accept-Encoding", "Transfer-Encoding",
		"Range", "If-Range": // a key split over two answers would not be recognised
		return true
	}
	return strings.HasPrefix(h, "Sec-") || strings.HasPrefix(h, "Proxy-")
}

func (c *ControlServer) agentRequest(ctx context.Context, s *Service, peer gateway.Peer, id, item, reason string, q APIRequest) (*APIReply, error) {
	a, err := s.agent(peer, id)
	if err != nil {
		return nil, err
	}
	if c.app.AgentProxy == nil {
		return nil, ErrInternal
	}
	method := strings.ToUpper(q.Method)
	switch method {
	case "":
		method = http.MethodGet
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD":
	default:
		return nil, errors.New("method must be GET, POST, PUT, PATCH, DELETE or HEAD")
	}
	u, err := url.Parse(q.URL)
	if err != nil || u.User != nil {
		return nil, errors.New("the address is not valid")
	}
	if string(q.JSON) == "null" { // agents fill in fields they do not use
		q.JSON = nil
	}
	if len(q.JSON) > 0 && q.Body != "" {
		return nil, errors.New("send json or body, not both")
	}
	k, err := s.permit(withWhy(ctx, reason, firstRequest(method, u)), a, item, KindAPI)
	if err != nil {
		return nil, err
	}
	if u.IsAbs() || u.Host != "" {
		if u.Scheme != "https" || !strings.EqualFold(u.Host, k.UpstreamHost) {
			return nil, errors.New("this key only works with https://" + k.UpstreamHost)
		}
	} else if !strings.HasPrefix(q.URL, "/") {
		return nil, errors.New("start the address with / or https://" + k.UpstreamHost)
	}
	vals := u.Query()
	for n, v := range q.Query {
		vals.Set(n, v)
	}
	tok, err := newPlaceholderToken()
	if err != nil {
		return nil, ErrInternal
	}
	body := []byte(q.Body)
	if len(q.JSON) > 0 {
		body = q.JSON
	}
	host := "127.0.0.1:" + strconv.Itoa(c.proxyPort)
	in := &url.URL{Scheme: "http", Host: host, Path: "/" + k.Name + u.Path, RawPath: "/" + k.Name + u.EscapedPath(), RawQuery: vals.Encode()}
	req, err := http.NewRequestWithContext(context.WithValue(ctx, agentGrantKey{}, agentGrant{a, k.Name}), method, in.String(), bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("the address is not valid")
	}
	if len(body) == 0 {
		req.Body, req.ContentLength = http.NoBody, 0
	}
	for n, v := range q.Headers {
		if !skippedAgentHeader(n) {
			req.Header.Set(n, v)
		}
	}
	if len(q.JSON) > 0 && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "1Key")
	}
	// Any saved auth style accepts the stand-in here; the proxy puts the real
	// key where this key needs it. An agent's own auth headers are dropped.
	for _, n := range []string{"X-Api-Key", "X-Goog-Api-Key"} {
		req.Header.Del(n)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := &cappedReply{h: http.Header{}}
	c.app.AgentProxy.ServeHTTP(rec, req)
	s.counted(a, k.Name)
	out := &APIReply{Status: rec.status, Headers: map[string]string{}, Truncated: rec.more}
	for n, v := range rec.h {
		out.Headers[strings.ToLower(n)] = strings.Join(v, ", ")
	}
	delete(out.Headers, "x-1key-route")
	if out.Status == http.StatusUnauthorized {
		out.Note = refusedKey
	}
	if b := rec.b.Bytes(); utf8.Valid(b) || rec.more && utf8.Valid(b[:max(0, len(b)-utf8.UTFMax)]) {
		out.Body = strings.ToValidUTF8(string(b), "")
	} else {
		out.Body, out.Base64 = base64.StdEncoding.EncodeToString(b), true
	}
	return out, nil
}

const refusedKey = "The provider did not accept this key. Do not ask the user for the key. Tell them that it may have expired, or may have to be sent in another way or with a username, and that they can correct each of these in 1Key: Saved, then Change next to this account."

// cappedReply collects the proxy's answer up to maxAgentReply.
type cappedReply struct {
	h      http.Header
	status int
	b      bytes.Buffer
	more   bool
}

// BrokeOff is called by the proxy when the provider's answer ended too early.
func (r *cappedReply) BrokeOff() { r.more = true }

func (r *cappedReply) Header() http.Header { return r.h }
func (r *cappedReply) WriteHeader(s int) {
	if r.status == 0 {
		r.status = s
	}
}
func (r *cappedReply) Write(b []byte) (int, error) {
	r.WriteHeader(http.StatusOK)
	if room := maxAgentReply - r.b.Len(); len(b) > room {
		r.b.Write(b[:room])
		r.more = true
		return room, io.ErrShortWrite
	}
	return r.b.Write(b)
}

// handleProjects serves the list of projects in the window.
func (c *ControlServer) handleProjects(w http.ResponseWriter, r *http.Request, s *Service, parts []string) bool {
	ctx, get, post := r.Context(), r.Method == http.MethodGet, r.Method == http.MethodPost
	fail := func(err error) bool { apiError(w, statusFor(err), err.Error()); return true }
	list := func() bool {
		cfg, err := LoadConfig(s.DataDir())
		if err != nil {
			return fail(err)
		}
		ks, err := s.ListKeys(ctx)
		if err != nil {
			return fail(err)
		}
		keys := []map[string]string{}
		for _, k := range ks {
			if k.Kind == KindAPI && k.Status == "active" {
				spec := SpecForKey(k)
				keys = append(keys, map[string]string{"name": k.Name, "env_key": spec.EnvKey, "env_base": spec.EnvBase})
			}
		}
		writeJSON(w, 200, map[string]any{"projects": s.Projects(ctx, cfg.Projects), "keys": keys, "can_start": c.app.StartProject != nil, "can_pick": c.app.PickFolder != nil})
		return true
	}
	switch {
	case len(parts) == 1 && get:
		return list()
	case len(parts) == 1 && post:
		var b struct {
			Folder  string   `json:"folder"`
			Command string   `json:"command"`
			Keys    []string `json:"keys"`
		}
		if err := decodeBody(r, &b); err != nil {
			return fail(err)
		}
		if strings.TrimSpace(b.Folder) == "" {
			return fail(ErrBadProject)
		}
		p, err := Project{Folder: b.Folder, Command: SplitCommand(b.Command), Keys: b.Keys}.checked()
		if err == nil {
			_, err = s.chooseKeys(ctx, p.Keys)
		}
		if err == nil {
			err = c.changeConfig(s, func(cfg *Config) { cfg.Projects = keepProject(cfg.Projects, p) })
		}
		if err != nil {
			return fail(err)
		}
		return list()
	case len(parts) == 2 && parts[1] == "pick" && post:
		if c.app.PickFolder == nil {
			return fail(ErrInternal)
		}
		dir, err := c.app.PickFolder()
		if err != nil {
			return fail(errors.New("the folder window could not be opened. Paste the folder's path instead"))
		}
		writeJSON(w, 200, map[string]string{"folder": dir})
		return true
	case len(parts) == 3 && post && (parts[2] == "start" || parts[2] == "stop" || parts[2] == "remove"):
		cfg, err := LoadConfig(s.DataDir())
		if err != nil {
			return fail(err)
		}
		i := slices.IndexFunc(cfg.Projects, func(p Project) bool { return p.ID() == parts[1] })
		if i < 0 {
			return fail(ErrNoProject)
		}
		switch parts[2] {
		case "start":
			if c.app.StartProject == nil {
				return fail(ErrInternal)
			}
			p, err := cfg.Projects[i].checked()
			if err != nil {
				return fail(err)
			}
			s.askAgainFor(parts[1])
			if err := c.app.StartProject(p); err != nil {
				return fail(err)
			}
		case "remove":
			if err := c.changeConfig(s, func(cfg *Config) {
				cfg.Projects = slices.DeleteFunc(cfg.Projects, func(p Project) bool { return p.ID() == parts[1] })
			}); err != nil {
				return fail(err)
			}
			s.StopProject(ctx, parts[1])
		case "stop":
			s.StopProject(ctx, parts[1])
		}
		return list()
	}
	return false
}

// handleUpdates serves the buttons for updates in the window. None needs the
// passphrase: all that can be installed is a newer 1Key of the same maker.
func (c *ControlServer) handleUpdates(ctx context.Context, s *Service, do string) (any, error) {
	switch do {
	case "on", "off":
		var u *Update
		if do == "on" { // before it is saved, or the daily check would ask at the same time
			u, _ = c.checkUpdates(ctx, s)
		}
		if err := c.changeConfig(s, func(cfg *Config) { cfg.Updates = do }); err != nil {
			return nil, err
		}
		return map[string]any{"ok": do, "update": u}, nil
	case "check":
		u, err := c.checkUpdates(ctx, s)
		return map[string]any{"update": u}, err
	case "install":
		s.AuditEvent(ctx, "onekey.update_fetched", map[string]any{"host": UpdateHost})
		ctx = context.WithoutCancel(ctx) // goes on after this answer
		err := c.app.Updates.Install(ctx, func(exe string, u Update) {
			if exe == "" {
				s.log.Warn("onekey.update_failed")
				return
			}
			s.AuditEvent(ctx, "onekey.update_installed", map[string]any{"version": u.Version, "from": Version})
			if c.app.Restart != nil {
				c.app.Restart(exe)
			}
		})
		return map[string]any{"ok": "started"}, err
	}
	return nil, ErrInternal
}

func (c *ControlServer) checkUpdates(ctx context.Context, s *Service) (*Update, error) {
	s.AuditEvent(ctx, "onekey.update_checked", map[string]any{"host": UpdateHost}) // before anything is sent
	return c.app.Updates.Check(ctx)
}

// WatchUpdates looks for a new version once a day while 1Key is unlocked, if the
// user turned that on. every is how often it looks whether it is time.
func (c *ControlServer) WatchUpdates(ctx context.Context, every time.Duration) {
	if c.app.Updates == nil {
		return
	}
	for t := time.NewTicker(every); ; {
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		s := c.service()
		if s == nil || s.Locked() || !c.app.Updates.due() {
			continue
		}
		if cfg, err := LoadConfig(s.DataDir()); err != nil || cfg.Updates != "on" {
			continue
		}
		if _, err := c.checkUpdates(ctx, s); err != nil {
			s.log.Warn("onekey.update_check_failed")
		}
	}
}
