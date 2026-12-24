package onekey

// Projects: apps that need an API key while they run.
//
// `1key exec --ask` asks in the 1Key window instead of a terminal. The user
// sees the folder, the command and the keys, and allows exactly that. The app
// then gets run keys (runs.go): they work only in the program 1Key started for
// it and in what that starts. The same program may start the same command in
// the same folder again without a new question, until 1Key locks. An agent that
// was allowed everything for its session names the start first (AgentProject).
//
// The list of projects in onekey.json only saves typing. It gives no access,
// so nothing is gained by changing it.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"1api.local/core/internal/gateway"
	"1api.local/core/internal/procpeer"
)

const (
	maxProjects = 50
	maxCommand  = 300
	maxGrants   = 500 // an agent can name many commands in a session
)

var (
	ErrNoCommand   = errors.New("enter the command that starts the app, such as: npm run dev")
	ErrLongCommand = errors.New("that command is too long, or has characters that cannot be shown. Put it in a script and start that")
	ErrNoKeys      = errors.New("choose at least one API key")
	ErrNoProject   = errors.New("that project is not in the list any more")
	errNotOwnExec  = errors.New("only 1Key's own `1key exec` can ask for this. Start the project with the 1Key program that is open")
)

// Project is an app and the saved keys it runs with.
type Project struct {
	Folder  string   `json:"folder"`
	Command []string `json:"command"`
	Keys    []string `json:"keys"`
}

// ID names a project: a folder and a command.
func (p Project) ID() string {
	dir := p.Folder
	if runtime.GOOS == "windows" {
		dir = strings.ToLower(dir) // D:\App and d:\app are one folder
	}
	return digest(append([]string{dir}, p.Command...))
}

func digest(parts []string) string {
	b, _ := json.Marshal(parts)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:8])
}

// CommandLine is the command as the user reads it.
func (p Project) CommandLine() string {
	out := make([]string, len(p.Command))
	for i, a := range p.Command {
		if a == "" || strings.ContainsAny(a, " \t\"") {
			a = `"` + strings.ReplaceAll(a, `"`, `\"`) + `"`
		}
		out[i] = a
	}
	return strings.Join(out, " ")
}

// SplitCommand is the reverse of CommandLine. There is no shell: & and | are
// ordinary characters.
func SplitCommand(s string) []string {
	var out []string
	var cur strings.Builder
	in, quoted := false, false
	rs := []rune(s)
	for i := 0; i < len(rs); i++ {
		switch r := rs[i]; {
		case r == '\\' && i+1 < len(rs) && rs[i+1] == '"':
			cur.WriteRune('"')
			in = true
			i++
		case r == '"':
			quoted = !quoted
			in = true
		case unicode.IsSpace(r) && !quoted:
			if in {
				out = append(out, cur.String())
				cur.Reset()
			}
			in = false
		default:
			cur.WriteRune(r)
			in = true
		}
	}
	if in {
		out = append(out, cur.String())
	}
	return out
}

// checked returns p with a clean folder. What it holds can be shown in full.
func (p Project) checked() (Project, error) {
	dir, err := NormalizeProject(p.Folder)
	if err != nil {
		return p, err
	}
	p.Folder = dir
	if len(p.Command) == 0 || strings.TrimSpace(p.Command[0]) == "" {
		return p, ErrNoCommand
	}
	line := p.CommandLine()
	if plainText(line, maxCommand) != strings.Join(strings.Fields(line), " ") || strings.ContainsAny(line, "\r\n\t") || plainText(dir, 1000) != strings.Join(strings.Fields(dir), " ") {
		return p, ErrLongCommand
	}
	if len(p.Keys) == 0 {
		return p, ErrNoKeys
	}
	return p, nil
}

// projectAsk is what the user is asked about, and what exactly they allow.
type projectAsk struct {
	Project
	exe string // the program the command stands for
}

func (q projectAsk) uses(key string) bool {
	return slices.ContainsFunc(q.Keys, func(k string) bool { return strings.EqualFold(k, key) })
}

func (q projectAsk) grant(program string) string {
	keys := append([]string{}, q.Keys...)
	for i := range keys {
		keys[i] = strings.ToLower(keys[i])
	}
	sort.Strings(keys)
	return digest(append([]string{program, q.exe, q.ID()}, keys...))
}

// RunProject is a request of `1key exec --ask`.
type RunProject struct {
	Project     Project `json:"project"`
	Program     string  `json:"program"` // full path of what is started
	TTLSeconds  int64   `json:"ttl_seconds"`
	MaxRequests int64   `json:"max_requests"`
	PerMinute   int     `json:"per_minute"`
}

// AgentRun gives run keys to the process behind peer once the user has allowed
// its project. own lists the files of this 1Key: only `1key exec` says truly
// what it is about to start.
func (s *Service) AgentRun(ctx context.Context, peer gateway.Peer, id string, req RunProject, own []string, proxyPort int) (RunResult, Project, error) {
	none := func(err error) (RunResult, Project, error) { return RunResult{}, Project{}, err }
	a, err := s.agent(peer, id)
	if err != nil {
		return none(err)
	}
	if s.Locked() {
		return none(errAgentLocked)
	}
	if !s.ownProgram(a.root, own) {
		return none(errNotOwnExec)
	}
	s.agents.mu.Lock()
	a.run = true
	s.agents.mu.Unlock()
	if req.TTLSeconds < 0 || req.TTLSeconds > int64(MaxRunTTL/time.Second) {
		return none(errors.New("run expiry must be between 1 minute and 7 days"))
	}
	q, err := s.projectOf(ctx, req)
	if err != nil {
		return none(err)
	}
	g, ok := s.projectGranted(q.grant(a.program))
	if !ok {
		if err := s.askProject(ctx, a, q); err != nil {
			return none(err)
		}
	}
	res, err := s.StartRun(ctx, peer, RunRequest{Keys: q.Keys, TTL: time.Duration(req.TTLSeconds) * time.Second, MaxRequests: req.MaxRequests, PerMinute: req.PerMinute,
		Label: strings.TrimSuffix(filepath.Base(req.Program), filepath.Ext(req.Program)), Project: q.ID(), Session: g.session}, proxyPort)
	if err != nil || g.session == "" {
		return res, q.Project, err
	}
	if s.sessionOver(g.session) { // it ended meanwhile, perhaps before this run was on its list
		s.endRun(ctx, res.RunID, "session_ended")
		return none(ErrNoAgent)
	}
	return res, Project{}, nil // the list is for what the user chose
}

// projectOf checks what is to be started and describes it in full.
func (s *Service) projectOf(ctx context.Context, req RunProject) (projectAsk, error) {
	p, err := req.Project.checked()
	if err != nil {
		return projectAsk{}, err
	}
	keys, err := s.chooseKeys(ctx, p.Keys)
	if err != nil {
		return projectAsk{}, err
	}
	p.Keys = nil
	for _, k := range keys {
		p.Keys = append(p.Keys, k.Name)
	}
	if !filepath.IsAbs(req.Program) || plainText(req.Program, 1000) != strings.Join(strings.Fields(req.Program), " ") {
		return projectAsk{}, ErrLongCommand
	}
	return projectAsk{p, req.Program}, nil
}

// projectGranted returns the permission in force for a start.
func (s *Service) projectGranted(grant string) (projectGrant, bool) {
	s.agents.mu.Lock()
	g, ok := s.agents.projects[grant]
	s.agents.mu.Unlock()
	if !ok || !s.now().Before(g.at.Add(agentLife)) || g.session != "" && s.sessionOver(g.session) {
		return projectGrant{}, false
	}
	return g, true
}

func (s *Service) askProject(ctx context.Context, a *agentSession, q projectAsk) error {
	key := "project:" + q.ID() + ":" + q.grant(a.program)
	// The grant counts, not a yes noted here: it can be withdrawn. That yes may
	// also have come after an earlier call gave up waiting. Only a program that
	// 1Key cannot name has no grant.
	forget := func() {
		s.agents.mu.Lock()
		delete(a.allowed, key)
		s.agents.mu.Unlock()
	}
	if a.program != unknownProgram {
		forget()
	}
	err := s.askUser(ctx, a, ask{item: key, project: &q})
	if err == nil {
		forget()
	}
	return err
}

// AgentProject is the tool project_command: an agent says what it will start
// with `1key exec --ask`. If the user allowed it everything for its session,
// exactly that start needs no question any more; otherwise they are asked now.
// Nothing is handed out here, and `1key exec` tells what really starts.
func (s *Service) AgentProject(ctx context.Context, peer gateway.Peer, id string, req RunProject) (Project, error) {
	a, err := s.agent(peer, id)
	if err != nil {
		return Project{}, err
	}
	if s.Locked() {
		return Project{}, errAgentLocked
	}
	q, err := s.projectOf(ctx, req)
	if err != nil {
		return Project{}, err
	}
	// Programs that 1Key cannot name would share the answer: `1key exec` asks.
	if a.program == unknownProgram {
		return q.Project, nil
	}
	if _, ok := s.projectGranted(q.grant(a.program)); ok {
		return q.Project, nil
	}
	if !s.noteForSession(a, q) {
		return q.Project, s.askProject(ctx, a, q)
	}
	s.AuditEvent(ctx, "onekey.project_in_session", map[string]any{"agent": a.name, "project": q.Folder, "command": q.CommandLine(), "key": strings.Join(q.Keys, ", "), "program": a.program})
	return q.Project, nil
}

// noteForSession allows q if a's session covers all of its keys.
func (s *Service) noteForSession(a *agentSession, q projectAsk) bool {
	s.agents.mu.Lock()
	defer s.agents.mu.Unlock()
	if s.agents.byID[a.id] != a || a.run || slices.ContainsFunc(q.Keys, func(k string) bool { return !a.session[strings.ToLower(k)] }) {
		return false
	}
	for k, g := range s.agents.projects {
		if !s.now().Before(g.at.Add(agentLife)) {
			delete(s.agents.projects, k)
		}
	}
	if len(s.agents.projects) >= maxGrants {
		return false
	}
	if s.agents.projects == nil {
		s.agents.projects = map[string]projectGrant{}
	}
	s.agents.projects[q.grant(a.program)] = projectGrant{at: s.now(), projectAsk: q, session: a.id}
	return true
}

func isOwnProgram(p procpeer.Proc, own []string) bool {
	img, err := os.Stat(procpeer.Image(p.PID))
	if err != nil {
		return false
	}
	for _, f := range own {
		if o, err := os.Stat(f); err == nil && os.SameFile(img, o) {
			return true
		}
	}
	return false
}

type projectGrant struct {
	at time.Time
	projectAsk
	session string // id of the agent whose session allowed it, or empty: the user did
}

// projectAnswered records the user's answer to a question about a project.
func (s *Service) projectAnswered(ctx context.Context, a *agentSession, q *projectAsk, allow bool) {
	ev := "onekey.project_denied"
	if allow {
		ev = "onekey.project_allowed"
		s.agents.mu.Lock()
		// Not after a lock, and not for a program 1Key cannot name: any other
		// that it cannot name would share the answer.
		if s.agents.byID[a.id] == a && a.program != unknownProgram {
			if s.agents.projects == nil {
				s.agents.projects = map[string]projectGrant{}
			}
			s.agents.projects[q.grant(a.program)] = projectGrant{at: s.now(), projectAsk: *q}
		}
		s.agents.mu.Unlock()
	}
	s.AuditEvent(ctx, ev, map[string]any{"project": q.Folder, "command": q.CommandLine(), "key": strings.Join(q.Keys, ", "), "program": a.program})
}

// ProjectInfo is a project as the window shows it.
type ProjectInfo struct {
	ID      string   `json:"id"`
	Folder  string   `json:"folder"`
	Name    string   `json:"name"`
	Command string   `json:"command"`
	Keys    []string `json:"keys"`
	Allowed bool     `json:"allowed"` // needs no question now, for some program
	Runs    []string `json:"runs"`
}

// Projects describes the saved projects.
func (s *Service) Projects(ctx context.Context, saved []Project) []ProjectInfo {
	s.PruneRuns(ctx)
	runs := map[string][]string{}
	for id, p := range s.projectRuns() {
		runs[p] = append(runs[p], id)
	}
	allowed := map[string]bool{}
	s.agents.mu.Lock()
	for _, g := range s.agents.projects {
		if s.now().Before(g.at.Add(agentLife)) {
			allowed[g.ID()] = true
		}
	}
	s.agents.mu.Unlock()
	out := []ProjectInfo{}
	for _, p := range saved {
		id := p.ID()
		r := append([]string{}, runs[id]...)
		sort.Strings(r)
		out = append(out, ProjectInfo{ID: id, Folder: p.Folder, Name: filepath.Base(p.Folder), Command: p.CommandLine(), Keys: p.Keys, Allowed: allowed[id], Runs: r})
	}
	return out
}

// sessionRuns lists active runs that an agent's session allowed.
func (s *Service) sessionRuns(id string) []string {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	var out []string
	for _, rk := range s.runs {
		if rk.session == id && !slices.Contains(out, rk.id) {
			out = append(out, rk.id)
		}
	}
	return out
}

// projectRuns lists active runs that belong to a project.
func (s *Service) projectRuns() map[string]string {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	out := map[string]string{}
	for _, rk := range s.runs {
		if rk.project != "" {
			out[rk.id] = rk.project
		}
	}
	return out
}

// StopProject ends what runs of a project, and the permission to start it. An
// agent whose session had allowed it must ask before it starts any project.
func (s *Service) StopProject(ctx context.Context, id string) {
	s.agents.mu.Lock()
	for k, g := range s.agents.projects {
		if g.ID() == id {
			if a := s.agents.byID[g.session]; a != nil {
				a.session = nil
			}
			delete(s.agents.projects, k)
		}
	}
	s.agents.mu.Unlock()
	for run, p := range s.projectRuns() {
		if p == id {
			s.endRun(ctx, run, "revoked_by_user")
		}
	}
}

// askAgainFor forgets denials that would stop a project the user now starts.
func (s *Service) askAgainFor(id string) {
	s.agents.mu.Lock()
	defer s.agents.mu.Unlock()
	s.agents.noes = nil
	for k := range s.agents.denied {
		if strings.Contains(k, "|project:"+id+":") {
			delete(s.agents.denied, k)
		}
	}
}

// keepProject puts p into the list, or its new keys.
func keepProject(list []Project, p Project) []Project {
	for i := range list {
		if list[i].ID() == p.ID() {
			list[i] = p
			return list
		}
	}
	list = append(list, p)
	return list[max(0, len(list)-maxProjects):]
}
