package onekey

// Agents connected through `1key mcp`. An agent gets names of saved items and
// the results of using them, never what is saved.
//
//   - Each connection is tied to the process that opened it, as the operating
//     system reports it, so a copied session id is useless elsewhere.
//   - Nothing can be used until the user allows that agent that item in the
//     1Key window, by typing the passphrase. A click would not be enough:
//     other programs can click buttons.
//   - Permission is held in memory and ends with the agent, on lock, or when
//     the user ends it.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"1api.local/core/internal/browser"
	"1api.local/core/internal/gateway"
	"1api.local/core/internal/procpeer"
	"1api.local/core/internal/vault"
)

const (
	maxAgents    = 32
	maxAsks      = 32
	askPatience  = 40 * time.Second // how long one tool call waits for a click
	askLife      = 5 * time.Minute
	denialLife   = 10 * time.Minute
	agentLife    = 12 * time.Hour
	signInWithin = 45 * time.Second
)

var (
	ErrNoAgent     = errors.New("this agent's connection to 1Key has ended; restart the agent's 1Key MCP server")
	ErrNoItem      = errors.New("nothing is saved under that name; list the accounts to see what is available")
	ErrDenied      = errors.New("the user did not allow this. Do not ask again unless the user tells you to")
	ErrAskPending  = errors.New("waiting for the user: ask them to " + sayAllow + ", then try again")
	ErrTooMany     = errors.New("too many agents or requests are open; " + sayEnd)
	ErrNoPages     = errors.New(saySignIn)
	ErrNoPage      = errors.New("not signed in yet; sign in to that account first")
	ErrOtherSite   = errors.New("that address belongs to a different website than this account")
	errAgentLocked = errors.New("1Key is locked: ask the user to " + sayUnlock)
)

// pmPolicyWarning reports a managed-browser-policy that forces the password
// manager back on despite 1Key's hardening (audit A4). A package var so tests
// can stand in for the real registry/policy-file scan.
var pmPolicyWarning = browser.PasswordManagerPolicyWarning

// withPolicyWarning appends the A4 password-manager-policy warning to a
// sign-in note, but only when a password was actually typed into the browser
// (unsent sign-ins never touch the browser's password store).
func withPolicyWarning(note string, unsent bool) string {
	if unsent {
		return note
	}
	if w := pmPolicyWarning(); w != "" {
		return note + " Heads up: " + w + ". If the browser offers to save the password, the user should decline."
	}
	return note
}

type agentSession struct {
	id, name string
	program  string // the app that started it, from the operating system
	root     procpeer.Proc
	started  time.Time
	allowed  map[string]bool // lower-case item name
	calls    map[string]int
	pages    map[string]*browser.Page
	busy     map[string]bool // signing in right now
	ended    chan struct{}
}

type ask struct {
	id, agent, item string
	why             askWhy // as it was when asked: it does not change on screen
	created         time.Time
	decided         chan struct{} // closed with the decision made
}

// AgentInfo and AskInfo are what the window shows.
type AgentInfo struct {
	ID        string         `json:"id"`
	Name      string         `json:"name"`
	Program   string         `json:"program"`
	StartedAt string         `json:"started_at"`
	Items     map[string]int `json:"items"` // allowed item -> times used
	Pages     []string       `json:"pages"`
	Denied    []string       `json:"denied"` // not asked again for a while
}

type AskInfo struct {
	ID      string `json:"id"`
	Agent   string `json:"agent"`
	AgentID string `json:"agent_id"`
	Program string `json:"program"`
	Item    string `json:"item"`
	Site    string `json:"site"`
	Kind    string `json:"kind"`
	Reason  string `json:"reason,omitempty"` // the agent's own words
	First   string `json:"first,omitempty"`  // the request 1Key would make first
}

// ItemInfo is all an agent learns about a saved item.
type ItemInfo struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Site    string `json:"site"`
	Allowed bool   `json:"allowed"`
}

type agentState struct {
	mu     sync.Mutex
	byID   map[string]*agentSession
	asks   map[string]*ask
	denied map[string]time.Time // program + item -> when the user said no
	noes   []time.Time          // recent denials of any program
	onAsk  func()
	opener func(context.Context) (*browser.Page, error)
}

// SetAgentHooks connects the app: onAsk is called when the user is needed,
// open opens a private browser page.
func (s *Service) SetAgentHooks(onAsk func(), open func(context.Context) (*browser.Page, error)) {
	s.agents.mu.Lock()
	s.agents.onAsk, s.agents.opener = onAsk, open
	s.agents.mu.Unlock()
}

// ConnectAgent starts a session for the process behind peer.
func (s *Service) ConnectAgent(ctx context.Context, peer gateway.Peer, name string) (string, error) {
	root, err := s.binder.Owner(peer)
	if err != nil || root.PID <= 0 || root.Start == 0 {
		return "", ErrRunCaller
	}
	s.pruneAgents(ctx)
	a := &agentSession{id: "ag_" + RandomToken()[:32], name: cleanLabel(strings.ReplaceAll(name, " ", "-")), program: programOf(root), root: root, started: s.now(),
		allowed: map[string]bool{}, calls: map[string]int{}, pages: map[string]*browser.Page{}, busy: map[string]bool{}, ended: make(chan struct{})}
	s.agents.mu.Lock()
	if len(s.agents.byID) >= maxAgents {
		s.agents.mu.Unlock()
		return "", ErrTooMany
	}
	if s.agents.byID == nil {
		s.agents.byID, s.agents.asks = map[string]*agentSession{}, map[string]*ask{}
	}
	s.agents.byID[a.id] = a
	s.agents.mu.Unlock()
	return a.id, nil
}

// programOf names the app that started p, skipping shells and 1Key itself.
func programOf(p procpeer.Proc) string {
	for i, pid := 0, p.PPID; i < 6 && pid > 0; i++ {
		img := procpeer.Image(pid)
		base := strings.ToLower(strings.TrimSuffix(filepath.Base(img), filepath.Ext(img)))
		switch base {
		case "cmd", "powershell", "pwsh", "sh", "bash", "dash", "zsh", "fish", "conhost", "1key":
		default:
			if img != "" && base != "." {
				return img
			}
		}
		q, err := procpeer.Info(pid)
		if err != nil || q.PPID == pid {
			break
		}
		pid = q.PPID
	}
	return "unknown program"
}

func (s *Service) agent(peer gateway.Peer, id string) (*agentSession, error) {
	s.agents.mu.Lock()
	a := s.agents.byID[id]
	s.agents.mu.Unlock()
	if a == nil || !s.now().Before(a.started.Add(agentLife)) || s.binder.Allowed(peer, a.root) != nil {
		return nil, ErrNoAgent
	}
	return a, nil
}

func (s *Service) pruneAgents(ctx context.Context) {
	s.agents.mu.Lock()
	var all []*agentSession
	for _, a := range s.agents.byID {
		all = append(all, a)
	}
	for id, q := range s.agents.asks {
		if !s.now().Before(q.created.Add(askLife)) {
			delete(s.agents.asks, id)
			close(q.decided)
		}
	}
	s.agents.mu.Unlock()
	for _, a := range all {
		if !s.binder.Alive(a.root) || !s.now().Before(a.started.Add(agentLife)) {
			_ = s.EndAgent(ctx, a.id)
		}
	}
}

// AgentsActive reports whether any agent is connected.
func (s *Service) AgentsActive(ctx context.Context) bool {
	s.pruneAgents(ctx)
	s.agents.mu.Lock()
	defer s.agents.mu.Unlock()
	return len(s.agents.byID) > 0
}

// Agents and pending questions, for the window.
func (s *Service) Agents(ctx context.Context) ([]AgentInfo, []AskInfo) {
	s.pruneAgents(ctx)
	keys, _ := s.ListKeys(ctx)
	byName := map[string]KeyInfo{}
	for _, k := range keys {
		byName[strings.ToLower(k.Name)] = k
	}
	s.agents.mu.Lock()
	defer s.agents.mu.Unlock()
	as, qs := []AgentInfo{}, []AskInfo{}
	for _, a := range s.agents.byID {
		in := AgentInfo{ID: a.id, Name: a.name, Program: a.program, StartedAt: a.started.UTC().Format(time.RFC3339), Items: map[string]int{}, Pages: []string{}, Denied: []string{}}
		for it := range a.allowed {
			in.Items[byName[it].Name] = a.calls[it]
		}
		for it := range a.pages {
			in.Pages = append(in.Pages, byName[it].Name)
		}
		for it, k := range byName {
			if k.Status == "active" && !a.allowed[it] && s.deniedLocked(a, it) {
				in.Denied = append(in.Denied, k.Name)
			}
		}
		sort.Strings(in.Denied)
		as = append(as, in)
	}
	for _, q := range s.agents.asks {
		k, a := byName[q.item], s.agents.byID[q.agent]
		if a != nil {
			qs = append(qs, AskInfo{ID: q.id, Agent: a.name, AgentID: a.id, Program: a.program, Item: k.Name, Site: k.UpstreamHost, Kind: kindOf(k.AuthStyle),
				Reason: q.why.reason, First: q.why.first})
		}
	}
	sort.Slice(as, func(i, j int) bool { return as[i].ID < as[j].ID })
	sort.Slice(qs, func(i, j int) bool { return qs[i].ID < qs[j].ID })
	return as, qs
}

// deniedLocked reports a recent "Don't allow" for a's program and item. It
// counts for the program, so reconnecting does not allow asking again.
// Caller holds s.agents.mu.
func (s *Service) deniedLocked(a *agentSession, item string) bool {
	at, ok := s.agents.denied[a.program+"|"+item]
	if ok && s.now().Before(at.Add(denialLife)) {
		return true
	}
	// Someone keeps asking under other names: after three denials nobody may
	// ask for a while. What is already allowed keeps working.
	n := 0
	for _, t := range s.agents.noes {
		if s.now().Before(t.Add(denialLife)) {
			n++
		}
	}
	return n >= 3
}

// Decide answers a pending question. Only the window calls this, or `1key allow`
// and `1key deny` where there is no window (AppOptions.Terminal), and to allow
// it must have checked the passphrase for this very answer (app_api.go).
// also lists further items to allow the same agent.
func (s *Service) Decide(ctx context.Context, id string, allow bool, also []string) error {
	s.agents.mu.Lock()
	q := s.agents.asks[id]
	var a *agentSession
	items := []string{}
	if q != nil {
		a = s.agents.byID[q.agent]
		delete(s.agents.asks, id)
		if a != nil {
			items = append(items, q.item)
			if allow {
				for _, it := range also {
					if it = strings.ToLower(it); it != q.item {
						items = append(items, it)
					}
				}
			}
			for _, it := range items {
				if allow {
					a.allowed[it] = true
					delete(s.agents.denied, a.program+"|"+it)
				} else {
					if s.agents.denied == nil {
						s.agents.denied = map[string]time.Time{}
					}
					s.agents.denied[a.program+"|"+it] = s.now()
					s.agents.noes = append(s.agents.noes[max(0, len(s.agents.noes)-2):], s.now())
				}
			}
			if !allow && s.deniedLocked(a, "") { // three denials: drop what is waiting too
				for oid, o := range s.agents.asks {
					delete(s.agents.asks, oid)
					close(o.decided)
				}
			}
			for oid, o := range s.agents.asks { // answered by the same click
				if allow && o.agent == a.id && a.allowed[o.item] {
					delete(s.agents.asks, oid)
					close(o.decided)
				}
			}
		}
		close(q.decided)
	}
	s.agents.mu.Unlock()
	if a == nil {
		return errors.New("that request has already ended")
	}
	ev := "onekey.agent_allowed"
	if !allow {
		ev = "onekey.agent_denied"
	}
	for i, it := range items {
		d := map[string]any{"agent": a.name, "program": filepath.Base(a.program), "key": it}
		if i == 0 && q.why.reason != "" { // the first is the one that was asked for
			d["reason"] = q.why.reason
		}
		s.AuditEvent(ctx, ev, d)
	}
	return nil
}

// AskAgain forgets the denials for an agent's program.
func (s *Service) AskAgain(id string) error {
	s.agents.mu.Lock()
	defer s.agents.mu.Unlock()
	a := s.agents.byID[id]
	if a == nil {
		return ErrNoAgent
	}
	s.agents.noes = nil
	for k := range s.agents.denied {
		if strings.HasPrefix(k, a.program+"|") {
			delete(s.agents.denied, k)
		}
	}
	return nil
}

// EndAgent disconnects an agent and closes its pages.
func (s *Service) EndAgent(ctx context.Context, id string) error {
	s.agents.mu.Lock()
	a := s.agents.byID[id]
	delete(s.agents.byID, id)
	var pages []*browser.Page
	if a != nil {
		close(a.ended)
		for _, p := range a.pages {
			pages = append(pages, p)
		}
		a.pages, a.allowed = map[string]*browser.Page{}, map[string]bool{}
		for qid, q := range s.agents.asks {
			if q.agent == id {
				delete(s.agents.asks, qid)
				close(q.decided)
			}
		}
	}
	s.agents.mu.Unlock()
	for _, p := range pages {
		go p.Close()
	}
	if a == nil {
		return ErrNoAgent
	}
	return nil
}

// endAllAgents runs on lock: every permission and signed-in page ends.
func (s *Service) endAllAgents() {
	s.agents.mu.Lock()
	ids := make([]string, 0, len(s.agents.byID))
	for id := range s.agents.byID {
		ids = append(ids, id)
	}
	s.agents.mu.Unlock()
	for _, id := range ids {
		_ = s.EndAgent(context.Background(), id)
	}
	s.agents.mu.Lock()
	s.agents.denied, s.agents.noes = nil, nil
	s.agents.mu.Unlock()
}

// forgetItem withdraws permission for an item that was expired or deleted.
func (s *Service) forgetItem(name string) {
	name = strings.ToLower(name)
	s.agents.mu.Lock()
	defer s.agents.mu.Unlock()
	for _, a := range s.agents.byID {
		delete(a.allowed, name)
		if p := a.pages[name]; p != nil {
			delete(a.pages, name)
			go p.Close()
		}
	}
	for id, q := range s.agents.asks {
		if q.item == name {
			delete(s.agents.asks, id)
			close(q.decided)
		}
	}
}

// AgentItems lists what an agent may ask to use.
func (s *Service) AgentItems(ctx context.Context, peer gateway.Peer, id string) ([]ItemInfo, error) {
	a, err := s.agent(peer, id)
	if err != nil {
		return nil, err
	}
	if s.Locked() {
		return nil, errAgentLocked
	}
	keys, err := s.ListKeys(ctx)
	if err != nil {
		return nil, err
	}
	s.agents.mu.Lock()
	defer s.agents.mu.Unlock()
	out := []ItemInfo{}
	for _, k := range keys {
		if k.Status == "active" {
			out = append(out, ItemInfo{Name: k.Name, Kind: k.Kind, Site: k.UpstreamHost, Allowed: a.allowed[strings.ToLower(k.Name)]})
		}
	}
	return out, nil
}

func (s *Service) isAllowed(a *agentSession, item string) bool {
	s.agents.mu.Lock()
	defer s.agents.mu.Unlock()
	return s.agents.byID[a.id] == a && a.allowed[strings.ToLower(item)]
}

// permit returns once the user has allowed a to use item of this kind,
// asking them if needed.
func (s *Service) permit(ctx context.Context, a *agentSession, item, kind string) (KeyInfo, error) {
	if s.Locked() {
		return KeyInfo{}, errAgentLocked
	}
	k, found, err := s.loadKey(ctx, item)
	if err != nil {
		return KeyInfo{}, ErrInternal
	}
	if !found || k.Status != "active" {
		return KeyInfo{}, ErrNoItem
	}
	if k.Kind != kind {
		if kind == KindAPI {
			return KeyInfo{}, errors.New("that is a website login: use sign_in")
		}
		return KeyInfo{}, errors.New("that is an API key: use api_request")
	}
	key := strings.ToLower(k.Name)
	s.agents.mu.Lock()
	if s.agents.byID[a.id] != a {
		s.agents.mu.Unlock()
		return KeyInfo{}, ErrNoAgent
	}
	if a.allowed[key] {
		s.agents.mu.Unlock()
		return k, nil
	}
	if s.deniedLocked(a, key) {
		s.agents.mu.Unlock()
		return KeyInfo{}, ErrDenied
	}
	var q *ask
	for _, x := range s.agents.asks {
		if x.agent == a.id && x.item == key {
			q = x
		}
	}
	if q == nil {
		if len(s.agents.asks) >= maxAsks {
			s.agents.mu.Unlock()
			return KeyInfo{}, ErrTooMany
		}
		q = &ask{id: "ask_" + RandomToken()[:16], agent: a.id, item: key, why: whyOf(ctx), created: s.now(), decided: make(chan struct{})}
		s.agents.asks[q.id] = q
	}
	tell := s.agents.onAsk
	s.agents.mu.Unlock()
	if tell != nil {
		go tell()
	}
	t := time.NewTimer(s.askPatience)
	defer t.Stop()
	select {
	case <-q.decided:
	case <-t.C:
		return KeyInfo{}, ErrAskPending
	case <-ctx.Done():
		return KeyInfo{}, ErrAskPending
	}
	if s.isAllowed(a, key) {
		return k, nil
	}
	s.agents.mu.Lock()
	denied := s.deniedLocked(a, key)
	s.agents.mu.Unlock()
	if denied {
		return KeyInfo{}, ErrDenied
	}
	return KeyInfo{}, ErrAskPending
}

func (s *Service) counted(a *agentSession, item string) {
	s.agents.mu.Lock()
	a.calls[strings.ToLower(item)]++
	s.agents.mu.Unlock()
}

// ---- API keys ----

type agentGrant struct {
	a    *agentSession
	item string
}

type agentGrantKey struct{}

// agentResolver serves the in-process proxy used for api_request. The grant
// comes from the request's context, which only AgentRequest creates.
type agentResolver struct{ s *Service }

func (r agentResolver) Resolve(ctx context.Context, route, _ string) (*gateway.Grant, error) {
	g, ok := ctx.Value(agentGrantKey{}).(agentGrant)
	if !ok || !strings.EqualFold(route, g.item) || !r.s.isAllowed(g.a, g.item) {
		return nil, gateway.ErrUnknownPlaceholder
	}
	s := r.s
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ukd == nil {
		return nil, gateway.ErrLocked
	}
	cancel := s.cancelChan()
	k, use, err := s.openKey(ctx, s.ukd, g.item, map[string]any{"agent": g.a.name}, func() bool { return s.isAllowed(g.a, g.item) })
	if err != nil {
		return nil, err
	}
	return &gateway.Grant{KeyName: k.Name, Project: "agent:" + g.a.name, UpstreamHost: k.UpstreamHost, AuthStyle: k.AuthStyle, Secret: s.idle.while(registeringSecret{use}), Cancel: cancel, CancelRun: g.a.ended}, nil
}

func (r agentResolver) Record(ctx context.Context, rec gateway.CallRecord) { r.s.Record(ctx, rec) }

// AgentResolver is the resolver for the proxy given to SetAgentGateway.
func (s *Service) AgentResolver() gateway.Resolver { return agentResolver{s} }

// ---- website logins ----

// AgentSignIn signs in to a saved website in a private page and returns what
// the page then shows, with the login removed.
func (s *Service) AgentSignIn(ctx context.Context, peer gateway.Peer, id, item string) (browser.View, string, error) {
	a, err := s.agent(peer, id)
	if err != nil {
		return browser.View{}, "", err
	}
	k, err := s.permit(ctx, a, item, KindLogin)
	if err != nil {
		return browser.View{}, "", err
	}
	defer s.idle.begin()()
	key := strings.ToLower(k.Name)
	s.agents.mu.Lock()
	if a.busy[key] {
		s.agents.mu.Unlock()
		return browser.View{}, "", errors.New("already signing in to that account; wait for the first call to finish")
	}
	a.busy[key] = true
	p, open := a.pages[key], s.agents.opener
	s.agents.mu.Unlock()
	defer func() {
		s.agents.mu.Lock()
		delete(a.busy, key)
		s.agents.mu.Unlock()
	}()
	if open == nil {
		return browser.View{}, "", ErrNoPages
	}
	ctx, cancel := context.WithTimeout(ctx, signInWithin)
	defer cancel()
	if p != nil {
		select {
		case <-p.Gone():
			go p.Close()
			p = nil
		default:
		}
	}
	if p == nil {
		if p, err = open(ctx); err != nil {
			return browser.View{}, "", err
		}
		s.agents.mu.Lock()
		if s.agents.byID[a.id] != a || !a.allowed[key] {
			s.agents.mu.Unlock()
			go p.Close()
			return browser.View{}, "", ErrNoAgent
		}
		a.pages[key] = p
		s.agents.mu.Unlock()
	}
	var res browser.SignInResult
	err = s.useLogin(ctx, a, k.Name, func(ctx context.Context, l loginSecret) error {
		var e error
		res, e = p.SignIn(ctx, browser.Login{URL: l.URL, Username: l.Username, Password: l.Password})
		res.At = newLoginCleaner(l).address(res.At)
		return e
	})
	s.counted(a, k.Name)
	outcome := "ok"
	switch {
	case errors.Is(err, browser.ErrElsewhere):
		outcome = "different site"
		err = errors.New("nothing was typed: the saved link leads to " + res.At + ". If that is right, the user must save the login again with that address")
	case errors.Is(err, browser.ErrNoForm):
		outcome = "no form"
		err = errors.New("no sign-in form was found. Read the page (there may be a cookie notice or a Sign in button to click), then call sign_in again")
	case errors.Is(err, browser.ErrNotSignIn):
		outcome = "not a sign-in form"
		err = errors.New("nothing was typed: 1Key does not recognise the form as a sign-in to this website. The user can sign in by hand in the browser window 1Key opened; then read the page")
	case err != nil:
		outcome = "failed"
	case res.Still:
		outcome = "form still showing"
	}
	if res.Unsent {
		outcome = "password not given: this website works on it inside the page"
	}
	if res.TwoFA == "needed" {
		outcome = "needs 2FA from the user"
	}
	s.AuditEvent(ctx, "onekey.signed_in", map[string]any{"agent": a.name, "key": k.Name, "host": k.UpstreamHost, "result": outcome})
	if err != nil {
		return browser.View{}, "", err
	}
	note := "Signed in. Read the page to confirm."
	if res.Still {
		note = "The site is still asking for a password. The saved login may be wrong, or the site needs another step: the user can finish it in the browser window 1Key opened."
	}
	if res.TwoFA == "needed" {
		note = "The username and password were accepted, but this website now asks for a two-factor (2FA) code. 1Key does not handle 2FA. Tell the user to open the 1Key sign-in window and complete the 2FA step themselves, then read the page again. Never ask the user to paste a 2FA code to you."
	}
	if res.Unsent {
		note = "Not signed in: this website works on the password inside the page, and 1Key never puts a password in a page. The user can sign in by hand in the browser window 1Key opened; then read the page. Trying again will not help."
	}
	// A4: when a password was actually typed into the browser, warn if a
	// managed policy may have re-enabled the browser's own password manager,
	// so the agent can tell the user not to let it save the password.
	note = withPolicyWarning(note, res.Unsent)
	v, err := s.readPage(ctx, a, k.Name, p, 0)
	return v, note, err
}

// useLogin decrypts a login for fn. No lock is held while fn runs, so
// locking 1Key stays instant; fn's context ends on lock, on expiry of any
// item and when the agent is ended.
func (s *Service) useLogin(ctx context.Context, a *agentSession, item string, fn func(context.Context, loginSecret) error) error {
	defer s.idle.begin()() // before the lock is taken: see LockIfIdle
	var l loginSecret
	cancelled := s.cancelChan()
	err := func() error {
		s.mu.RLock()
		defer s.mu.RUnlock()
		if s.ukd == nil {
			return errAgentLocked
		}
		_, use, err := s.openKey(ctx, s.ukd, item, map[string]any{"agent": a.name}, func() bool { return s.isAllowed(a, item) })
		if err != nil {
			return ErrNoItem
		}
		if err := use.Use(func(b []byte) error { return json.Unmarshal(b, &l) }); err != nil {
			return ErrInternal
		}
		return nil
	}()
	if err != nil {
		return err
	}
	l.register()
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	go func() {
		select {
		case <-cancelled:
		case <-a.ended:
		case <-ctx.Done():
		}
		stop()
	}()
	return fn(ctx, l)
}

// loginForCleaning returns a login only to remove it from page text. That is
// not logged as a use.
func (s *Service) loginForCleaning(ctx context.Context, a *agentSession, item string) (loginSecret, error) {
	var l loginSecret
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ukd == nil {
		return l, errAgentLocked
	}
	k, found, err := s.loadKeyRow(ctx, item)
	if err != nil || !found || k.Status != "active" || !s.isAllowed(a, item) {
		return l, ErrNoItem
	}
	want, err := sealedRecord(k.Name, k.Provider, k.UpstreamHost, k.AuthStyle)
	if err != nil {
		return l, ErrNoItem
	}
	_, use, err := s.ukd.core.DecryptForUse(ctx, vault.DecryptRequest{Actor: actorLocal, Purpose: purposeOne, ScopeOrg: vault.ScopeOrgLocal, CredentialID: k.credentialID},
		func(context.Context, *sql.Tx) error { return nil })
	if err != nil {
		return l, ErrNoItem
	}
	if !use.SealedFor(want) {
		use.Release()
		return l, ErrNoItem
	}
	if err := use.Use(func(b []byte) error { return json.Unmarshal(b, &l) }); err != nil {
		return loginSecret{}, ErrInternal
	}
	return l, nil
}

// readPage returns a page with the saved login removed from everything.
func (s *Service) readPage(ctx context.Context, a *agentSession, item string, p *browser.Page, from int) (browser.View, error) {
	v, err := p.Read(ctx)
	if err != nil {
		return browser.View{}, err
	}
	l, err := s.loginForCleaning(ctx, a, item)
	if err != nil {
		return browser.View{}, err // never return text that was not checked
	}
	// 1Key is not held up while this runs: a long page takes a moment.
	v = newLoginCleaner(l).view(v)
	if s.onCleaned != nil {
		s.onCleaned()
	}
	if s.Locked() || !s.isAllowed(a, item) {
		return browser.View{}, ErrNoPage
	}
	v.Text, v.More = part(v.Text, from) // only after cleaning
	return v, nil
}

func (c loginCleaner) view(v browser.View) browser.View {
	v.URL, v.Title, v.Text = c.address(v.URL), c.clean(v.Title), c.clean(v.Text)
	if v.Cut { // the cut may have split a login: drop far more than one's length
		rs := []rune(v.Text)
		v.Text = string(rs[:max(0, len(rs)-20000)])
	}
	return v
}

// PageAction is one step an agent takes on a signed-in page.
type PageAction struct {
	Do    string `json:"do"` // read | open | click | type
	URL   string `json:"url,omitempty"`
	Ref   int    `json:"ref,omitempty"`
	Text  string `json:"text,omitempty"`
	Enter bool   `json:"enter,omitempty"`
	From  int    `json:"from,omitempty"`
}

// AgentPage acts on a page opened by AgentSignIn.
func (s *Service) AgentPage(ctx context.Context, peer gateway.Peer, id, item string, act PageAction) (browser.View, error) {
	a, err := s.agent(peer, id)
	if err != nil {
		return browser.View{}, err
	}
	key := strings.ToLower(item)
	s.agents.mu.Lock()
	p := a.pages[key]
	ok := a.allowed[key]
	s.agents.mu.Unlock()
	if p == nil || !ok {
		return browser.View{}, ErrNoPage
	}
	defer s.idle.begin()() // working on a page is use, and is not cut off
	if s.Locked() {
		return browser.View{}, errAgentLocked
	}
	select {
	case <-p.Gone():
		return browser.View{}, ErrNoPage
	default:
	}
	k, _, err := s.loadKey(ctx, item)
	if err != nil {
		return browser.View{}, ErrInternal
	}
	switch act.Do {
	case "read":
	case "open":
		u, uerr := cleanLink(act.URL)
		if uerr != nil {
			return browser.View{}, uerr
		}
		if !sameSite(k.UpstreamHost, u.Host) {
			return browser.View{}, ErrOtherSite
		}
		err = p.Open(ctx, u.String())
	case "click":
		err = p.Click(ctx, act.Ref)
	case "type":
		if utf8.RuneCountInString(act.Text) > 4000 {
			return browser.View{}, errors.New("that text is too long: at most 4000 characters at a time")
		}
		err = p.Type(ctx, act.Ref, act.Text, act.Enter)
	default:
		return browser.View{}, errors.New("unknown page action")
	}
	if err != nil {
		return browser.View{}, err
	}
	s.counted(a, item)
	if act.Do != "read" {
		s.AuditEvent(ctx, "onekey.page_action", map[string]any{"agent": a.name, "key": k.Name, "action": act.Do})
		act.From = 0
	}
	return s.readPage(ctx, a, item, p, act.From)
}
