package onekey

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"1api.local/core/internal/canary"
	"1api.local/core/internal/procpeer"
)

func TestSplitCommand(t *testing.T) {
	for in, want := range map[string][]string{
		"npm run dev":                  {"npm", "run", "dev"},
		`  "C:\My App\run.exe"  -x ""`: {`C:\My App\run.exe`, "-x", ""},
		`python -c "print(\"hi\")"`:    {"python", "-c", `print("hi")`},
		"a & b":                        {"a", "&", "b"},
		" ":                            nil,
	} {
		got := SplitCommand(in)
		if !slices.Equal(got, want) {
			t.Errorf("%q: %q", in, got)
		}
		if got != nil && !slices.Equal(SplitCommand(Project{Command: got}.CommandLine()), got) {
			t.Errorf("%q does not survive being shown", in)
		}
	}
}

type projectBed struct {
	*stack
	t    *testing.T
	fb   *fakeBinder
	page *testPage
	cl   *Client
	dir  string
	exe  string
	c    *clock
}

func anyProgram(procpeer.Proc, []string) bool { return true }

func newProjectBed(t *testing.T) *projectBed {
	s, fb := agentStack(t)
	b := &projectBed{stack: s, t: t, fb: fb, dir: t.TempDir(), c: &clock{t: time.Now()}}
	s.svc.now = b.c.now
	s.svc.ownProgram = anyProgram
	b.exe = filepath.Join(b.dir, "npm.cmd")
	for _, k := range []string{"openai", "anthropic"} {
		if _, err := s.svc.AddKey(context.Background(), AddKeyRequest{Name: k, Provider: k, Secret: fakeKey(canary.NewRegistered("project-" + k))}); err != nil {
			t.Fatal(err)
		}
	}
	b.page, b.cl = openPage(t, s, nil), controlClient(t, s, "")
	if b.page.open(testPass) != 200 {
		t.Fatal("open")
	}
	return b
}

// start is one `1key exec --ask`. Its program is known to 1Key as program.
func (b *projectBed) start(program string, edit func(*RunProject)) (RunResult, error) {
	b.t.Helper()
	ctx := context.Background()
	var c struct{ Agent string }
	if err := b.cl.Do(ctx, "POST", "agent/connect", map[string]string{"name": "1key-exec"}, &c); err != nil {
		b.t.Fatal(err)
	}
	b.svc.agents.mu.Lock()
	b.svc.agents.byID[c.Agent].program = program
	b.svc.agents.mu.Unlock()
	r := RunProject{Project: Project{Folder: b.dir, Command: []string{"npm", "run", "dev"}, Keys: []string{"openai"}}, Program: b.exe}
	if edit != nil {
		edit(&r)
	}
	var res RunResult
	err := b.cl.Do(ctx, "POST", "agent/run", map[string]any{"agent": c.Agent, "run": r}, &res)
	return res, err
}

func (b *projectBed) asks() []AskInfo {
	var st pageState
	b.page.do("GET", "state", nil, &st)
	return st.Asks
}

func (b *projectBed) answer(id string, allow bool) int {
	if allow {
		return b.page.do("POST", "asks/"+id+"/allow", map[string]any{"passphrase": testPass, "also": []string{"anthropic"}}, nil)
	}
	return b.page.do("POST", "asks/"+id+"/deny", nil, nil)
}

func waiting(err error) bool { return err != nil && err.Error() == ErrAskPending.Error() }

// The user sees what will run and allows exactly that, with the passphrase.
func TestProjectIsAskedAndLocked(t *testing.T) {
	b := newProjectBed(t)
	b.svc.askPatience = 8 * time.Second
	b.svc.now = time.Now
	type result struct {
		res RunResult
		err error
	}
	done := make(chan result, 1)
	go func() { r, err := b.start("agent.exe", nil); done <- result{r, err} }()
	var q AskInfo
	for i := 0; q.ID == ""; i++ {
		if as := b.asks(); len(as) > 0 {
			q = as[0]
		} else if i > 100 {
			t.Fatal("no question")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if q.Kind != KindProject || q.Folder != b.dir || q.Command != "npm run dev" || q.Exe != b.exe || q.Keys != "openai" || q.Site != "api.openai.com" || q.Program != "agent.exe" {
		t.Errorf("%+v", q)
	}
	if st := b.page.do("POST", "asks/"+q.ID+"/allow", map[string]any{"passphrase": "wrong"}, nil); st != 401 {
		t.Fatalf("wrong passphrase: %d", st)
	}
	st := b.answer(q.ID, true)
	for i := 0; st == 429 && i < 40; i++ { // the wrong one makes the next wait
		time.Sleep(100 * time.Millisecond)
		st = b.answer(q.ID, true)
	}
	if st != 200 {
		t.Fatal(st)
	}
	r := <-done
	if r.err != nil || !slices.Equal(r.res.Keys, []string{"openai"}) || len(r.res.Vars) != 2 {
		t.Fatalf("%+v %v", r.res, r.err)
	}
	tok, base := r.res.Vars["OPENAI_API_KEY"], r.res.Vars["OPENAI_BASE_URL"]
	if !strings.HasPrefix(tok, "1k_") {
		t.Fatal("not a stand-in")
	}
	if st, body := callProxy(t, base, tok); st != 200 {
		t.Fatalf("its own program: %d %s", st, body)
	}
	b.fb.set(false, true)
	if st, body := callProxy(t, base, tok); st != 403 {
		t.Fatalf("another program: %d %s", st, body)
	}
	b.fb.set(true, true)

	// It is listed, and the user can take the key away.
	var list struct{ Projects []ProjectInfo }
	b.page.do("GET", "projects", nil, &list)
	if len(list.Projects) != 1 || len(list.Projects[0].Runs) != 1 || !list.Projects[0].Allowed || list.Projects[0].Command != "npm run dev" {
		t.Fatalf("%+v", list)
	}
	if b.page.do("POST", "projects/"+list.Projects[0].ID+"/stop", nil, &list) != 200 || len(list.Projects[0].Runs) != 0 || list.Projects[0].Allowed {
		t.Fatalf("%+v", list)
	}
	if st, _ := callProxy(t, base, tok); st == 200 {
		t.Fatal("the key still works after Stop")
	}
	rows, err := b.svc.Audit(context.Background(), 20)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(rows, func(e AuditEntry) bool {
		return e.Event == "onekey.project_allowed" && e.Details["project"] == b.dir && e.Details["command"] == "npm run dev"
	}) {
		t.Error("the answer is not in the log")
	}
}

// An answer covers one program, folder, command, file and set of keys.
func TestProjectAnswerCoversNothingElse(t *testing.T) {
	b := newProjectBed(t)
	if _, err := b.start("agent.exe", nil); !waiting(err) {
		t.Fatal(err)
	}
	if st := b.answer(b.asks()[0].ID, true); st != 200 {
		t.Fatal(st)
	}
	if _, err := b.start("agent.exe", nil); err != nil {
		t.Fatalf("the same start asks again: %v", err)
	}
	other := t.TempDir()
	for name, try := range map[string]struct {
		program string
		edit    func(*RunProject)
	}{
		"another program":         {"other.exe", nil},
		"another folder":          {"agent.exe", func(r *RunProject) { r.Project.Folder = other }},
		"another command":         {"agent.exe", func(r *RunProject) { r.Project.Command = []string{"npm", "run", "steal"} }},
		"arguments cut elsewhere": {"agent.exe", func(r *RunProject) { r.Project.Command = []string{"npm", "run dev"} }},
		"another file":            {"agent.exe", func(r *RunProject) { r.Program = filepath.Join(other, "npm.cmd") }},
		"one more key":            {"agent.exe", func(r *RunProject) { r.Project.Keys = []string{"openai", "anthropic"} }},
	} {
		if _, err := b.start(try.program, try.edit); !waiting(err) {
			t.Errorf("%s: %v", name, err)
		}
		for _, q := range b.asks() {
			b.svc.agents.mu.Lock()
			id := b.svc.agents.asks[q.ID].agent
			b.svc.agents.mu.Unlock()
			_ = b.svc.EndAgent(context.Background(), id)
		}
	}
	b.c.t = b.c.t.Add(agentLife)
	if _, err := b.start("agent.exe", nil); !waiting(err) {
		t.Errorf("after 12 hours: %v", err)
	}
}

func TestProjectAnswerEndsWithLockAndKey(t *testing.T) {
	b := newProjectBed(t)
	ctx := context.Background()
	allow := func() {
		t.Helper()
		if _, err := b.start("agent.exe", nil); !waiting(err) {
			t.Fatal(err)
		}
		if st := b.answer(b.asks()[0].ID, true); st != 200 {
			t.Fatal(st)
		}
	}
	allow()
	b.svc.Lock()
	if _, err := b.start("agent.exe", nil); err == nil || waiting(err) {
		t.Fatalf("locked: %v", err)
	}
	if b.page.open(testPass) != 200 {
		t.Fatal("open")
	}
	if _, err := b.start("agent.exe", nil); !waiting(err) {
		t.Fatalf("after a lock: %v", err)
	}
	if st := b.answer(b.asks()[0].ID, true); st != 200 {
		t.Fatal(st)
	}
	if err := b.svc.RevokeKey(ctx, "openai"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.start("agent.exe", nil); err == nil || waiting(err) {
		t.Fatalf("erased key: %v", err)
	}
	// Two programs 1Key cannot name must not share an answer.
	use := func(r *RunProject) { r.Project.Keys = []string{"anthropic"} }
	if _, err := b.start(unknownProgram, use); !waiting(err) {
		t.Fatal(err)
	}
	if st := b.answer(b.asks()[0].ID, true); st != 200 {
		t.Fatal(st)
	}
	if _, err := b.start(unknownProgram, use); !waiting(err) {
		t.Fatalf("unknown program: %v", err)
	}
}

func TestProjectDenied(t *testing.T) {
	b := newProjectBed(t)
	if _, err := b.start("agent.exe", nil); !waiting(err) {
		t.Fatal(err)
	}
	if st := b.answer(b.asks()[0].ID, false); st != 200 {
		t.Fatal(st)
	}
	if _, err := b.start("agent.exe", nil); err == nil || err.Error() != ErrDenied.Error() {
		t.Fatal(err)
	}
	if b.page.do("POST", "projects", map[string]any{"folder": b.dir, "command": "npm run dev", "keys": []string{"openai"}}, nil) != 200 {
		t.Fatal("save")
	}
	var started Project
	b.ctl.app.StartProject = func(p Project) error { started = p; return nil }
	id := Project{Folder: b.dir, Command: []string{"npm", "run", "dev"}}.ID()
	if b.page.do("POST", "projects/"+id+"/start", nil, nil) != 200 || started.Folder != b.dir {
		t.Fatalf("%+v", started)
	}
	// Start asks again, but by itself allows nothing.
	if _, err := b.start(startedHere, nil); !waiting(err) {
		t.Fatal(err)
	}
}

// Only 1Key's own program says truly what it starts.
func TestProjectRunNeedsOwnProgram(t *testing.T) {
	b := newProjectBed(t)
	b.svc.ownProgram = isOwnProgram
	b.fb.owner = procpeer.Proc{PID: os.Getpid(), PPID: 1, Start: 5}
	if !isOwnProgram(b.fb.owner, []string{os.Args[0]}) || isOwnProgram(b.fb.owner, []string{"", "missing"}) {
		t.Fatal("isOwnProgram")
	}
	b.fb.owner.PID = 999999999
	if _, err := b.start("agent.exe", nil); err == nil || err.Error() != errNotOwnExec.Error() {
		t.Fatal(err)
	}
	if len(b.asks()) != 0 {
		t.Fatal("the user was asked")
	}
	// A session that is not on the list of agents may use nothing else.
	b.svc.ownProgram = func(procpeer.Proc, []string) bool { return true }
	var c struct{ Agent string }
	ctx := context.Background()
	if err := b.cl.Do(ctx, "POST", "agent/connect", map[string]string{"name": "x"}, &c); err != nil {
		t.Fatal(err)
	}
	run := RunProject{Project: Project{Folder: b.dir, Command: []string{"npm"}, Keys: []string{"openai"}}, Program: b.exe}
	if err := b.cl.Do(ctx, "POST", "agent/run", map[string]any{"agent": c.Agent, "run": run}, nil); !waiting(err) {
		t.Fatal(err)
	}
	if err := b.cl.Do(ctx, "POST", "agent/request", agentCall{Agent: c.Agent, Account: "openai", Request: APIRequest{URL: "/v1/x"}}, nil); err == nil || err.Error() != ErrNoAgent.Error() {
		t.Fatal(err)
	}
	var st pageState
	b.page.do("GET", "state", nil, &st)
	if slices.ContainsFunc(st.Agents, func(a AgentInfo) bool { return a.ID == c.Agent }) {
		t.Fatalf("%+v", st.Agents)
	}
}

func TestProjectListIsChecked(t *testing.T) {
	b := newProjectBed(t)
	save := func(folder, command string, keys ...string) int {
		return b.page.do("POST", "projects", map[string]any{"folder": folder, "command": command, "keys": keys}, nil)
	}
	for name, st := range map[string]int{
		"no folder":   save("", "npm start", "openai"),
		"not there":   save(filepath.Join(b.dir, "nope"), "npm start", "openai"),
		"no command":  save(b.dir, " ", "openai"),
		"no key":      save(b.dir, "npm start"),
		"unknown key": save(b.dir, "npm start", "nope"),
		"hidden text": save(b.dir, "npm start \u202e", "openai"),
		"too long":    save(b.dir, strings.Repeat("a ", 400), "openai"),
	} {
		if st < 400 {
			t.Errorf("%s: %d", name, st)
		}
	}
	if save(b.dir, "npm start", "openai") != 200 || save(b.dir, "npm start", "anthropic") != 200 {
		t.Fatal("save")
	}
	var list struct {
		Projects []ProjectInfo
		Keys     []map[string]string
	}
	b.page.do("GET", "projects", nil, &list)
	if len(list.Projects) != 1 || !slices.Equal(list.Projects[0].Keys, []string{"anthropic"}) || len(list.Keys) != 2 || list.Keys[0]["env_key"] == "" {
		t.Fatalf("%+v", list)
	}
	// The list is nobody's but the page's, and it is only a list.
	if err := b.cl.Do(context.Background(), "GET", "projects", nil, nil); err == nil {
		t.Error("the control token reads the list")
	}
	if _, err := b.start("agent.exe", func(r *RunProject) {
		r.Project.Command, r.Project.Keys = []string{"npm", "start"}, []string{"anthropic"}
	}); !waiting(err) {
		t.Errorf("a saved project needs no question: %v", err)
	}
	if b.page.do("POST", "projects/"+list.Projects[0].ID+"/remove", nil, &list) != 200 || len(list.Projects) != 0 {
		t.Fatalf("%+v", list)
	}
	raw, _ := json.Marshal(list)
	if strings.Contains(string(raw), "sk-") {
		t.Fatal("a key in the list")
	}
}
