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
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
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
	run      bool            // `1key exec --ask`, there only to ask (projects.go)
	session  map[string]bool // allowed together "for the session": projects may use these
	ended    chan struct{}
}

type ask struct {
	id, agent, item string
	why             askWhy      // as it was when asked: it does not change on screen
	project         *projectAsk // a question about a project, not about one item
	move            *moveAsk    // a question about one more address of a login
	created         time.Time
	decided         chan struct{} // closed with the decision made
}

// moveAsk: the website of a login signs people in at another address.
type moveAsk struct{ item, to string } // to: "https://id.example.com"

func (m moveAsk) key() string { return "address:" + strings.ToLower(m.item) + ":" + m.to }

// AgentInfo and AskInfo are what the window shows.
type AgentInfo struct {
	ID        string         `json:"id"`
	Name      string         `json:"name"`
	Program   string         `json:"program"`
	StartedAt string         `json:"started_at"`
	Items     map[string]int `json:"items"` // allowed item -> times used
	Pages     []string       `json:"pages"`
	Denied    []string       `json:"denied"` // not asked again for a while
	Session   bool           `json:"session"`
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
	// Of a project (Kind "project"):
	Folder  string `json:"folder,omitempty"`
	Command string `json:"command,omitempty"`
	Exe     string `json:"exe,omitempty"` // the file it starts
	Keys    string `json:"keys,omitempty"`
	// Of one more address (Kind "address"):
	To string `json:"to,omitempty"`
}

// Kinds of a question that is not about using one item.
const (
	KindProject = "project"
	KindAddress = "address"
)

// ItemInfo is all an agent learns about a saved item.
type ItemInfo struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Site    string `json:"site"`
	Allowed bool   `json:"allowed"`
	// Where the code of a project finds an API key and its address.
	EnvKey  string `json:"env_key,omitempty"`
	EnvBase string `json:"env_base,omitempty"`
}

type agentState struct {
	mu       sync.Mutex
	byID     map[string]*agentSession
	asks     map[string]*ask
	denied   map[string]time.Time    // program + item -> when the user said no
	noes     []time.Time             // recent denials of any program
	projects map[string]projectGrant // what the user allowed (projectAsk.grant)
	onAsk    func()
	opener   func(context.Context) (*browser.Page, error)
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

const (
	unknownProgram = "unknown program"
	// startedHere: the user pressed Start in the window. No other program can
	// be the parent: that needs access to this process (ProtectProcess).
	startedHere = "1Key, with Start"
)

// programOf names the app that started p, skipping shells and 1Key itself.
func programOf(p procpeer.Proc) string {
	for i, pid := 0, p.PPID; i < 6 && pid > 0; i++ {
		if pid == os.Getpid() {
			return startedHere
		}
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
	return unknownProgram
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

// sessionOver reports whether an agent's session has ended, also when nobody
// has noticed yet (pruneAgents runs only when someone looks).
func (s *Service) sessionOver(id string) bool {
	s.agents.mu.Lock()
	a := s.agents.byID[id]
	s.agents.mu.Unlock()
	return a == nil || !s.now().Before(a.started.Add(agentLife)) || !s.binder.Alive(a.root)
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
		if a.run {
			continue
		}
		in := AgentInfo{ID: a.id, Name: a.name, Program: a.program, StartedAt: a.started.UTC().Format(time.RFC3339), Items: map[string]int{}, Pages: []string{}, Denied: []string{}, Session: len(a.session) > 0}
		for it := range a.allowed {
			if k, ok := byName[it]; ok { // not an address, see askAddress
				in.Items[k.Name] = a.calls[it]
			}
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
		if a != nil && q.project != nil {
			var sites []string
			for _, n := range q.project.Keys {
				sites = append(sites, byName[strings.ToLower(n)].UpstreamHost)
			}
			qs = append(qs, AskInfo{ID: q.id, Agent: a.name, AgentID: a.id, Program: a.program, Item: filepath.Base(q.project.Folder), Site: strings.Join(sites, ", "), Kind: KindProject,
				Folder: q.project.Folder, Command: q.project.CommandLine(), Exe: q.project.exe, Keys: strings.Join(q.project.Keys, ", "), Reason: q.why.reason})
		} else if a != nil && q.move != nil {
			k = byName[strings.ToLower(q.move.item)]
			qs = append(qs, AskInfo{ID: q.id, Agent: a.name, AgentID: a.id, Program: a.program, Item: k.Name, Site: k.UpstreamHost, Kind: KindAddress, To: strings.TrimPrefix(q.move.to, "https://")})
		} else if a != nil {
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

// Answer is what the user decided. Also and Session count only when a question
// about an item is allowed.
type Answer struct {
	Allow   bool
	Also    []string // further items for the same agent; the window showed their names
	Session bool     // these were all: the agent may also start projects with them
}

// Decide answers a pending question. Only the window calls this, or `1key allow`
// and `1key deny` where there is no window (AppOptions.Terminal), and to allow
// it must have checked the passphrase for this very answer (app_api.go).
func (s *Service) Decide(ctx context.Context, id string, ans Answer) error {
	allow, saved := ans.Allow, map[string]bool{}
	if allow && len(ans.Also) > 0 {
		keys, err := s.ListKeys(ctx)
		if err != nil {
			return err
		}
		for _, k := range keys {
			saved[strings.ToLower(k.Name)] = k.Status == "active"
		}
	}
	s.agents.mu.Lock()
	if q := s.agents.asks[id]; q != nil && q.move != nil && allow {
		s.agents.mu.Unlock()
		// Saved first: with the answer in place, the sign-in goes on.
		if err := s.addAddress(ctx, *q.move); err != nil {
			return err
		}
		s.agents.mu.Lock()
	}
	q := s.agents.asks[id]
	var a *agentSession
	items := []string{}
	if q != nil {
		a = s.agents.byID[q.agent]
		delete(s.agents.asks, id)
		if a != nil {
			items = append(items, q.item)
			if allow && q.project == nil && q.move == nil {
				for _, it := range ans.Also {
					// A name that is not saved must not become a permission later.
					if it = strings.ToLower(it); it != q.item && saved[it] {
						items = append(items, it)
					}
				}
			}
			for _, it := range items {
				if allow {
					a.allowed[it] = true
					if ans.Session && q.project == nil && q.move == nil {
						if a.session == nil {
							a.session = map[string]bool{}
						}
						a.session[it] = true
					}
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
		if a == nil || q.project == nil { // a project's answer is recorded first
			close(q.decided)
		}
	}
	s.agents.mu.Unlock()
	if a == nil {
		return errors.New("that request has already ended")
	}
	if q.project != nil {
		s.projectAnswered(ctx, a, q.project, allow)
		close(q.decided)
		return nil
	}
	if q.move != nil {
		ev := "onekey.address_allowed"
		if !allow {
			ev = "onekey.address_denied"
		}
		s.AuditEvent(ctx, ev, map[string]any{"key": q.move.item, "to": strings.TrimPrefix(q.move.to, "https://")})
		return nil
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
		if i == 0 && allow && ans.Session {
			d["session"] = true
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

// EndAgent disconnects an agent, closes its pages and ends the projects that
// it could start only because of its session.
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
		a.pages, a.allowed, a.session = map[string]*browser.Page{}, map[string]bool{}, nil
		for qid, q := range s.agents.asks {
			if q.agent == id {
				delete(s.agents.asks, qid)
				close(q.decided)
			}
		}
		for k, g := range s.agents.projects {
			if g.session == id {
				delete(s.agents.projects, k)
			}
		}
	}
	s.agents.mu.Unlock()
	for _, p := range pages {
		go p.Close()
	}
	// On a lock there are none left, so this takes no lock that is held.
	for _, run := range s.sessionRuns(id) {
		s.endRun(ctx, run, "session_ended")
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
	s.agents.denied, s.agents.noes, s.agents.projects = nil, nil, nil
	s.agents.mu.Unlock()
}

// forgetItem withdraws permission for an item that was expired or deleted.
func (s *Service) forgetItem(name string) {
	name = strings.ToLower(name)
	s.agents.mu.Lock()
	defer s.agents.mu.Unlock()
	for _, a := range s.agents.byID {
		delete(a.allowed, name)
		delete(a.session, name)
		if p := a.pages[name]; p != nil {
			delete(a.pages, name)
			go p.Close()
		}
	}
	for id, q := range s.agents.asks {
		if q.item == name || q.project != nil && q.project.uses(name) || q.move != nil && strings.EqualFold(q.move.item, name) {
			delete(s.agents.asks, id)
			close(q.decided)
		}
	}
	for k, g := range s.agents.projects {
		if g.uses(name) {
			delete(s.agents.projects, k)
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
			it := ItemInfo{Name: k.Name, Kind: k.Kind, Site: k.UpstreamHost, Allowed: a.allowed[strings.ToLower(k.Name)]}
			if k.Kind == KindAPI {
				spec := SpecForKey(k)
				it.EnvKey, it.EnvBase = spec.EnvKey, spec.EnvBase
			}
			out = append(out, it)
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
	s.agents.mu.Lock()
	run := a.run
	s.agents.mu.Unlock()
	if run {
		return KeyInfo{}, ErrNoAgent // it is not on the list of agents, so it may use nothing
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
	if err := s.askUser(ctx, a, ask{item: strings.ToLower(k.Name)}); err != nil {
		return KeyInfo{}, err
	}
	return k, nil
}

// askAddress returns nil once the user has allowed one more address for a login.
// That is saved with the login (addAddress), so it is asked only once.
func (s *Service) askAddress(ctx context.Context, a *agentSession, m moveAsk) error {
	err := s.askUser(ctx, a, ask{item: m.key(), move: &m})
	s.agents.mu.Lock()
	delete(a.allowed, m.key()) // the saved login counts, not this
	s.agents.mu.Unlock()
	return err
}

// askUser returns nil once the user has allowed a to use what.item: the
// lower-case name of an item, or what stands for a project or an address.
func (s *Service) askUser(ctx context.Context, a *agentSession, what ask) error {
	key := what.item
	s.agents.mu.Lock()
	if s.agents.byID[a.id] != a {
		s.agents.mu.Unlock()
		return ErrNoAgent
	}
	if a.allowed[key] {
		s.agents.mu.Unlock()
		return nil
	}
	if s.deniedLocked(a, key) {
		s.agents.mu.Unlock()
		return ErrDenied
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
			return ErrTooMany
		}
		q = &ask{id: "ask_" + RandomToken()[:16], agent: a.id, item: key, project: what.project, move: what.move, why: whyOf(ctx), created: s.now(), decided: make(chan struct{})}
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
		return ErrAskPending
	case <-ctx.Done():
		return ErrAskPending
	}
	if s.isAllowed(a, key) {
		return nil
	}
	s.agents.mu.Lock()
	denied := s.deniedLocked(a, key)
	s.agents.mu.Unlock()
	if denied {
		return ErrDenied
	}
	return ErrAskPending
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
	whole := ctx // the user takes their time to answer (askAddress)
	ctx, cancel := context.WithTimeout(whole, signInWithin)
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
	var to string
	signIn := func(ctx context.Context, l loginSecret) error {
		var e error
		res, e = p.SignIn(ctx, browser.Login{URL: l.URL, Email: l.Email, Username: l.Username, Password: l.Password, Also: l.Also})
		c := newLoginCleaner(l)
		to, res.At, res.Asks = res.At, c.address(res.At), c.clean(res.Asks)
		return e
	}
	err = s.useLogin(ctx, a, k.Name, signIn)
	// Many websites sign people in at another address, such as the one of the
	// company they belong to. Whether that is right, only the user can say.
	for i := 0; i < 2 && errors.Is(err, browser.ErrElsewhere) && res.Form && strings.HasPrefix(to, "https://"); i++ {
		if e := s.askAddress(whole, a, moveAsk{k.Name, to}); e != nil {
			if !errors.Is(e, ErrDenied) {
				return browser.View{}, "", e
			}
			err = errors.New("nothing was typed: the website signs people in at " + res.At + ", and the user did not allow this login to be used there")
			break
		}
		var again context.CancelFunc
		ctx, again = context.WithTimeout(whole, signInWithin)
		defer again()
		err = s.useLogin(ctx, a, k.Name, signIn)
	}
	s.counted(a, k.Name)
	outcome := "ok"
	switch {
	case errors.Is(err, browser.ErrElsewhere):
		outcome = "different site"
		err = errors.New("nothing was typed: the saved link leads to " + res.At + ", where 1Key sees no sign-in form. Read the page. If the link is wrong, the user must remove the login in 1Key and add it again with the address of the sign-in page")
	case errors.Is(err, browser.ErrNeedsEmail):
		outcome = "email address missing"
		err = errors.New("nothing was typed: this website asks for an email address and only a username is saved. The user can add the email address in the 1Key app: Change, next to this login")
	case errors.Is(err, browser.ErrNeedsPhone):
		outcome = "phone number missing"
		err = errors.New("nothing was typed: this website asks for a phone number and none is saved. If it also signs people in with a password, the user can put the phone number in the username box in the 1Key app: Change, next to this login. If it only sends codes, they sign in by hand in the window 1Key opened; then read the page")
	case errors.Is(err, browser.ErrNeedsMore):
		outcome = "website asks for more"
		err = fmt.Errorf("nothing was typed: besides the login, this website insists on %q, which 1Key does not save. The user can sign in by hand in the window 1Key opened; then read the page", res.Asks)
	case errors.Is(err, browser.ErrHuman):
		outcome = "website checks for a person"
		err = errors.New("nothing was typed: the website is checking that a person is there. Ask the user to finish that check in the window 1Key opened, then call sign_in again. Some websites never let an automated window through; then the user signs in by hand there, or not at all")
	case errors.Is(err, browser.ErrCode):
		outcome = "website sent a code or link"
		err = errors.New("the website did not ask for the password: it sent the user a code or a link instead. The user can finish in the window 1Key opened; then read the page. Never ask the user to give you the code or link")
	case errors.Is(err, browser.ErrNoPassword):
		outcome = "website asked for no password"
		err = errors.New("the website got the email address, username or phone number but did not ask for the password. Read the page for the reason, such as an unknown account; the user can also finish in the window 1Key opened")
	case errors.Is(err, browser.ErrFramed):
		outcome = "form in a frame of another website"
		err = errors.New("nothing was typed: the sign-in form belongs to " + res.At + " and is only shown inside this page, where 1Key does not type. The user can sign in by hand in the window 1Key opened; then read the page")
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
		outcome = "password not sent by the website"
	}
	if res.TwoFA == "needed" {
		outcome = "needs 2FA from the user"
	}
	done := map[string]any{"agent": a.name, "key": k.Name, "host": k.UpstreamHost, "result": outcome}
	if u, err := url.Parse(res.Typed); err == nil && u.Host != "" && u.Host != k.UpstreamHost {
		done["at"] = u.Host // the login went there, see askAddress
	}
	s.AuditEvent(ctx, "onekey.signed_in", done)
	if err != nil {
		return browser.View{}, "", err
	}
	note := "Signed in. Read the page to confirm."
	if res.Still {
		note = "The site is still asking for a password. The saved login may be wrong, or the site needs another step: the user can finish it in the browser window 1Key opened."
		if res.Lacks != "" { // "email", "username" or "phone"
			note = "The site is still asking for a password. It asks for the " + res.Lacks + " of the account, which is not saved, so 1Key gave it the other one. The user can add it in the 1Key app: Change, next to this login."
		}
	}
	if res.TwoFA == "needed" {
		note = "The username and password were accepted, but this website now asks for a two-factor (2FA) code. 1Key does not handle 2FA. Tell the user to open the 1Key sign-in window and complete the 2FA step themselves, then read the page again. Never ask the user to paste a 2FA code to you."
	}
	if res.Unsent {
		note = "Not signed in: the website did not send the form with the password. Look on the page for the reason, such as a CAPTCHA. It can also be that this website works on the password inside the page, where 1Key never puts it. The user can sign in by hand in the browser window 1Key opened; then read the page. 1Key has emptied the fields again: a message that they are required means nothing."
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

// alsoSite reports whether host belongs to an address the user allowed for the
// login besides its own.
func (s *Service) alsoSite(ctx context.Context, a *agentSession, item, host string) bool {
	l, err := s.loginForCleaning(ctx, a, item)
	return err == nil && slices.ContainsFunc(l.Also, func(o string) bool { return sameSite(strings.TrimPrefix(o, "https://"), host) })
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
		if !sameSite(k.UpstreamHost, u.Host) && !s.alsoSite(ctx, a, item, u.Host) {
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
