package onekey

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// sessionBed is a projectBed with an agent connected through `1key mcp`.
type sessionBed struct {
	*projectBed
	id string
}

func newSessionBed(t *testing.T) *sessionBed {
	b := &sessionBed{projectBed: newProjectBed(t)}
	if _, err := b.svc.AddLogin(context.Background(), "shop", "https://api.example.test/login", LoginInput{Username: "owner", Password: "correct-horse"}); err != nil {
		t.Fatal(err)
	}
	b.id = b.connect("agent.exe")
	return b
}

func (b *sessionBed) connect(program string) string {
	b.t.Helper()
	var c struct{ Agent string }
	if err := b.cl.Do(context.Background(), "POST", "agent/connect", map[string]string{"name": "robot"}, &c); err != nil {
		b.t.Fatal(err)
	}
	b.svc.agents.mu.Lock()
	b.svc.agents.byID[c.Agent].program = program
	b.svc.agents.mu.Unlock()
	return c.Agent
}

func (b *sessionBed) request(id, item string) error {
	return b.cl.Do(context.Background(), "POST", "agent/request", map[string]any{"agent": id, "account": item, "request": map[string]string{"url": "/v1/models"}}, nil)
}

// prepare is the tool project_command; the project is the one start() starts.
func (b *sessionBed) prepare(id string, edit func(*RunProject)) error {
	r := RunProject{Project: Project{Folder: b.dir, Command: []string{"npm", "run", "dev"}, Keys: []string{"openai"}}, Program: b.exe}
	if edit != nil {
		edit(&r)
	}
	return b.cl.Do(context.Background(), "POST", "agent/project", map[string]any{"agent": id, "run": r, "reason": "Try the new page"}, nil)
}

func (b *sessionBed) allowSession(id string, also ...string) {
	b.t.Helper()
	if err := b.request(id, "openai"); !waiting(err) {
		b.t.Fatal(err)
	}
	if st := b.page.do("POST", "asks/"+b.asks()[0].ID+"/allow", map[string]any{"passphrase": testPass, "also": also, "session": true}, nil); st != 200 {
		b.t.Fatal(st)
	}
}

// One passphrase allows what the window named: nothing saved later, no name
// that is not saved, and no other connection of the same program.
func TestSessionAllowsWhatWasShown(t *testing.T) {
	b := newSessionBed(t)
	ctx := context.Background()
	b.allowSession(b.id, "anthropic", "shop", "later")
	for _, k := range []string{"openai", "anthropic"} {
		if err := b.request(b.id, k); err != nil {
			t.Errorf("%s: %v", k, err)
		}
	}
	b.svc.agents.mu.Lock()
	a := b.svc.agents.byID[b.id]
	b.svc.agents.mu.Unlock()
	if !b.svc.isAllowed(a, "shop") {
		t.Error("the login was named and is not allowed")
	}
	if _, err := b.svc.AddKey(ctx, AddKeyRequest{Name: "later", Provider: "custom", Host: "api.example.test", Secret: []byte("sk-saved-afterwards")}); err != nil {
		t.Fatal(err)
	}
	if err := b.request(b.id, "later"); !waiting(err) {
		t.Errorf("saved later, never shown: %v", err)
	}
	if err := b.request(b.connect("agent.exe"), "anthropic"); !waiting(err) {
		t.Errorf("another connection: %v", err)
	}
	as, _ := b.svc.Agents(ctx)
	if i := slices.IndexFunc(as, func(x AgentInfo) bool { return x.ID == b.id }); i < 0 || !as[i].Session {
		t.Errorf("the window does not show it: %+v", as)
	}
	// Another address for a login is a question of its own, always.
	if err := b.svc.askAddress(ctx, a, moveAsk{"shop", "https://evil.example"}); !errors.Is(err, ErrAskPending) {
		t.Errorf("another address: %v", err)
	}
	b.svc.Lock()
	if b.page.open(testPass) != 200 {
		t.Fatal("open")
	}
	if err := b.request(b.connect("agent.exe"), "openai"); !waiting(err) {
		t.Errorf("after a lock: %v", err)
	}
}

// Only the window can say "for the session"; the agent's own call cannot.
func TestSessionNeedsThePassphrase(t *testing.T) {
	b := newSessionBed(t)
	if err := b.request(b.id, "openai"); !waiting(err) {
		t.Fatal(err)
	}
	id := b.asks()[0].ID
	if st := b.page.do("POST", "asks/"+id+"/allow", map[string]any{"passphrase": "wrong", "also": []string{"anthropic"}, "session": true}, nil); st != 401 {
		t.Fatal(st)
	}
	if err := b.cl.Do(context.Background(), "POST", "asks/"+id+"/allow", map[string]any{"passphrase": testPass, "session": true}, nil); err == nil {
		t.Fatal("the control token was enough")
	}
	if err := b.request(b.id, "anthropic"); !waiting(err) {
		t.Fatal(err)
	}
}

// Within a session the agent names a project first, and exactly that starts
// without a question.
func TestSessionStartsProjects(t *testing.T) {
	b := newSessionBed(t)
	b.allowSession(b.id)
	if err := b.prepare(b.id, nil); err != nil {
		t.Fatal(err)
	}
	res, err := b.start("agent.exe", nil)
	if err != nil {
		t.Fatalf("asks although allowed for the session: %v", err)
	}
	if st, body := callProxy(t, res.Vars["OPENAI_BASE_URL"], res.Vars["OPENAI_API_KEY"]); st != 200 {
		t.Fatalf("%d %s", st, body)
	}
	if as := b.asks(); len(as) != 0 {
		t.Fatalf("%+v", as)
	}
	other := t.TempDir()
	for name, try := range map[string]struct {
		program string
		edit    func(*RunProject)
	}{
		"another program": {"other.exe", nil},
		"another command": {"agent.exe", func(r *RunProject) { r.Project.Command = []string{"npm", "run", "steal"} }},
		"another folder":  {"agent.exe", func(r *RunProject) { r.Project.Folder = other }},
		"another file":    {"agent.exe", func(r *RunProject) { r.Program = filepath.Join(other, "npm.cmd") }},
		"one more key":    {"agent.exe", func(r *RunProject) { r.Project.Keys = []string{"openai", "anthropic"} }},
	} {
		if _, err := b.start(try.program, try.edit); !waiting(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A key that was not allowed is asked for, although the rest is allowed.
	if err := b.prepare(b.id, func(r *RunProject) { r.Project.Keys = []string{"anthropic"} }); !waiting(err) {
		t.Errorf("a key outside the session: %v", err)
	}
	// Projects of a session do not fill the user's own list.
	cfg, err := LoadConfig(b.svc.DataDir())
	if err != nil || len(cfg.Projects) != 0 {
		t.Errorf("%+v %v", cfg.Projects, err)
	}
	// It says so in the log.
	rows, err := b.svc.Audit(context.Background(), 60)
	if err != nil || !slices.ContainsFunc(rows, func(e AuditEntry) bool {
		return e.Event == "onekey.project_in_session" && e.Details["command"] == "npm run dev" && e.Details["agent"] == "robot"
	}) {
		t.Errorf("not in the log: %v", err)
	}
}

// Projects may use what was allowed together with them, not a key that was
// allowed later without a word about projects.
func TestSessionProjectsOnlyWithTheKeysShown(t *testing.T) {
	b := newSessionBed(t)
	b.allowSession(b.id)
	if err := b.request(b.id, "anthropic"); !waiting(err) {
		t.Fatal(err)
	}
	if b.page.do("POST", "asks/"+b.asks()[0].ID+"/allow", map[string]any{"passphrase": testPass}, nil) != 200 {
		t.Fatal("allow")
	}
	if err := b.request(b.id, "anthropic"); err != nil {
		t.Fatal(err)
	}
	with := func(k string) func(*RunProject) {
		return func(r *RunProject) { r.Project.Keys = []string{k} }
	}
	if err := b.prepare(b.id, with("anthropic")); !waiting(err) {
		t.Errorf("a key allowed on its own starts projects: %v", err)
	}
	b.page.do("POST", "asks/"+b.asks()[0].ID+"/deny", nil, nil)
	if err := b.prepare(b.id, with("openai")); err != nil {
		t.Fatal(err)
	}
	// Stop access is a no: the agent cannot simply name the project again.
	b.svc.StopProject(context.Background(), Project{Folder: b.dir, Command: []string{"npm", "run", "dev"}}.ID())
	if err := b.prepare(b.id, with("openai")); !waiting(err) {
		t.Errorf("after Stop access: %v", err)
	}
	if err := b.request(b.id, "openai"); err != nil {
		t.Errorf("Stop access of a project took more than the project: %v", err)
	}
}

// Without a session the same call asks, and shows why.
func TestProjectCommandAsks(t *testing.T) {
	b := newSessionBed(t)
	if err := b.prepare(b.id, nil); !waiting(err) {
		t.Fatal(err)
	}
	q := b.asks()[0]
	if q.Kind != KindProject || q.Command != "npm run dev" || q.Reason != "Try the new page" {
		t.Fatalf("%+v", q)
	}
	if b.page.do("POST", "asks/"+q.ID+"/allow", map[string]any{"passphrase": testPass, "session": true}, nil) != 200 {
		t.Fatal("allow")
	}
	if err := b.prepare(b.id, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := b.start("agent.exe", nil); err != nil {
		t.Fatal(err)
	}
	// Allowing one project is not a session, whatever the answer claims.
	if err := b.request(b.id, "openai"); !waiting(err) {
		t.Fatalf("the key itself: %v", err)
	}
	if err := b.prepare(b.id, func(r *RunProject) { r.Project.Command = []string{"npm", "test"} }); !waiting(err) {
		t.Fatalf("another project: %v", err)
	}
	// After Stop access the answer is used up.
	b.page.do("POST", "projects/"+Project{Folder: b.dir, Command: []string{"npm", "run", "dev"}}.ID()+"/stop", nil, nil)
	b.svc.StopProject(context.Background(), Project{Folder: b.dir, Command: []string{"npm", "run", "dev"}}.ID())
	if err := b.prepare(b.id, nil); !waiting(err) {
		t.Fatalf("after Stop: %v", err)
	}
	// A program 1Key cannot name gets no note that others could use.
	ghost := b.connect(unknownProgram)
	if err := b.prepare(ghost, func(r *RunProject) { r.Project.Keys = []string{"anthropic"} }); err != nil {
		t.Fatal(err)
	}
	if _, err := b.start(unknownProgram, func(r *RunProject) { r.Project.Keys = []string{"anthropic"} }); !waiting(err) {
		t.Fatalf("unknown program: %v", err)
	}
}

// The end of a session ends what it allowed, also a project that still runs.
func TestSessionEndTakesItsProjectsAlong(t *testing.T) {
	for name, end := range map[string]func(*sessionBed){
		"disconnect": func(b *sessionBed) {
			if b.page.do("POST", "agents/"+b.id+"/end", nil, nil) != 200 {
				b.t.Fatal("end")
			}
		},
		"key removed": func(b *sessionBed) {
			if err := b.svc.RemoveKey(context.Background(), "openai"); err != nil {
				b.t.Fatal(err)
			}
			if _, err := b.svc.AddKey(context.Background(), AddKeyRequest{Name: "openai", Provider: "openai", Secret: []byte("sk-another-0123456789")}); err != nil {
				b.t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := newSessionBed(t)
			b.allowSession(b.id)
			if err := b.prepare(b.id, nil); err != nil {
				t.Fatal(err)
			}
			res, err := b.start("agent.exe", nil)
			if err != nil {
				t.Fatal(err)
			}
			end(b)
			// Ended at once, not at its next request: an answer may be under way.
			if runs := b.svc.sessionRuns(b.id); name == "disconnect" && len(runs) > 0 {
				t.Errorf("still running: %v", runs)
			}
			if st, _ := callProxy(t, res.Vars["OPENAI_BASE_URL"], res.Vars["OPENAI_API_KEY"]); st == http.StatusOK {
				t.Error("the project still has the key")
			}
			// A new key under the old name is another key.
			if err := b.prepare(b.id, nil); name == "key removed" && !waiting(err) {
				t.Errorf("the new key was never allowed: %v", err)
			}
			if _, err := b.start("agent.exe", nil); !waiting(err) {
				t.Errorf("starts again: %v", err)
			}
		})
	}
}

// The same when the session ends by itself and nobody looks: the window is
// closed, so nothing asks 1Key which agents are still there.
func TestSessionThatEndsUnseenEndsItsProjects(t *testing.T) {
	for name, end := range map[string]func(*sessionBed){
		"agent closed": func(b *sessionBed) {
			b.svc.agents.mu.Lock()
			b.svc.agents.byID[b.id].root.PID = 778
			b.svc.agents.mu.Unlock()
			b.fb.mu.Lock()
			b.fb.dead = map[uint32]bool{778: true}
			b.fb.mu.Unlock()
		},
		"12 hours": func(b *sessionBed) { b.c.t = b.c.t.Add(agentLife) },
	} {
		t.Run(name, func(t *testing.T) {
			b := newSessionBed(t)
			b.allowSession(b.id)
			long := func(r *RunProject) { r.TTLSeconds = int64(MaxRunTTL.Seconds()) }
			if err := b.prepare(b.id, nil); err != nil {
				t.Fatal(err)
			}
			res, err := b.start("agent.exe", long)
			if err != nil {
				t.Fatal(err)
			}
			if st, body := callProxy(t, res.Vars["OPENAI_BASE_URL"], res.Vars["OPENAI_API_KEY"]); st != http.StatusOK {
				t.Fatalf("before: %d %s", st, body)
			}
			grant := projectAsk{Project{Folder: b.dir, Command: []string{"npm", "run", "dev"}, Keys: []string{"openai"}}, b.exe}.grant("agent.exe")
			if _, ok := b.svc.projectGranted(grant); !ok {
				t.Fatal("not the note this test is about")
			}
			end(b)
			if _, ok := b.svc.projectGranted(grant); ok {
				t.Error("the note outlived the session")
			}
			if st, _ := callProxy(t, res.Vars["OPENAI_BASE_URL"], res.Vars["OPENAI_API_KEY"]); st == http.StatusOK {
				t.Error("the project still has the key")
			}
			b.page.open(testPass) // the page may have to be opened again after so long
			if _, err := b.start("agent.exe", long); !waiting(err) {
				t.Errorf("starts again: %v", err)
			}
		})
	}
}

func TestKeysThatComeWithAUsername(t *testing.T) {
	for link, want := range map[string]SiteGuess{
		"https://www.kaggle.com/settings":        {APIHost: "www.kaggle.com", Auth: "basic", User: "Kaggle username", Known: true},
		"https://console.twilio.com/":            {APIHost: "api.twilio.com", Auth: "basic", User: "Account SID", Known: true},
		"https://app.mailgun.com/":               {APIHost: "api.mailgun.net", Auth: "basic", User: "Username", Username: "api", Known: true},
		"https://mycompany.atlassian.net/jira":   {APIHost: "mycompany.atlassian.net", Auth: "basic", User: "Email address", Known: true},
		"https://help.zendesk.com/agent":         {APIHost: "help.zendesk.com", Auth: "basic", User: "Email address, then /token", Known: true},
		"https://platform.openai.com/api-keys":   {APIHost: "api.openai.com", Auth: "bearer", Known: true},
		"https://jenkins.example.com/user/token": {APIHost: "jenkins.example.com", Auth: "bearer"},
	} {
		g, err := GuessSite(link)
		if err != nil || g.APIHost != want.APIHost || g.Auth != want.Auth || g.User != want.User || g.Username != want.Username || g.Known != want.Known {
			t.Errorf("%s: %+v %v", link, g, err)
		}
	}
	for d, k := range knownAPIs {
		if (k.user != "") != (k.auth == "basic") {
			t.Errorf("%s: a username is asked for exactly when it is sent", d)
		}
	}
}

// A key may itself contain a colon. The username must still be used.
func TestUsernameIsNeverDropped(t *testing.T) {
	s, _ := newTestService(t)
	for i, c := range []struct{ user, key, want string }{
		{"alice", "abc:0123456789", "alice:abc:0123456789"},
		{"alice", "alice:0123456789", "alice:0123456789"},
		{"me@example.test/token", "0123456789", "me@example.test/token:0123456789"},
	} {
		name := "k" + string(rune('a'+i))
		if _, err := s.AddKey(context.Background(), AddKeyRequest{Name: name, Provider: "custom", Host: "api.example.test", Auth: "basic", Username: c.user, Secret: []byte(c.key)}); err != nil {
			t.Fatal(err)
		}
		if got := savedSecret(t, s, name); got != c.want {
			t.Errorf("%q", got)
		}
	}
}

// Replacing a key in the window keeps its username, or takes a new one.
func TestNewKeyKeepsItsUsername(t *testing.T) {
	s, _ := agentStack(t)
	ctx := context.Background()
	if _, err := s.svc.AddKey(ctx, AddKeyRequest{Name: "mail", Provider: "custom", Host: "api.example.test", Auth: "basic", Username: "alice", Secret: []byte("first-key-01")}); err != nil {
		t.Fatal(err)
	}
	p := openPage(t, s, nil)
	if p.open(testPass) != 200 {
		t.Fatal("open")
	}
	for _, c := range []struct {
		user, key, want string
		status          int
	}{
		{"", "second-key-02", "alice:second-key-02", 200},
		{"", "with:colon-key-03", "alice:with:colon-key-03", 200},
		{"bob", "fourth-key-04", "bob:fourth-key-04", 200},
		{"a:b", "fifth-key-0005", "bob:fourth-key-04", 400},
		{"", "1k_placeholdervalue123", "bob:fourth-key-04", 400},
		{"", "short", "bob:fourth-key-04", 400},
	} {
		if st := p.do("POST", "keys/mail/rotate", map[string]any{"host": "api.example.test", "username": c.user, "secret": c.key}, nil); st != c.status {
			t.Errorf("%q %q: %d", c.user, c.key, st)
		}
		if got := savedSecret(t, s.svc, "mail"); got != c.want {
			t.Errorf("%q %q: saved %q", c.user, c.key, got)
		}
	}
}

// Every goal in docs/GOALS.md that is about the window has its words there.
func TestWindowOffersTheSession(t *testing.T) {
	html, js := readUIFile(t, "ui/index.html"), readUIFile(t, "ui/app.js")
	for _, w := range []string{`id="ask-all"`, "Allow for this session", "Everything else saved here", "Starting your projects with it too"} {
		if !strings.Contains(html+js, w) {
			t.Errorf("the window lost %q", w)
		}
	}
	if i, j := strings.Index(html, `name="keyuser"`), strings.Index(html, "How the key is sent"); i < 0 || i > j {
		t.Error("the username of a key is hidden among the details")
	}
	if _, err := os.Stat("../../docs/GOALS.md"); err != nil {
		t.Error(err)
	}
}
