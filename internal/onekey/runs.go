package onekey

// Strict mode (`1key exec`): run-scoped keys.
//
// A run key looks like a placeholder (1k_…) but:
//   - it exists ONLY in this process's memory: never in the datastore, never
//     in a file; the CLI hands it to one launched program via its environment;
//   - it is bound to a process: the proxy asks the OS which process opened
//     each connection, and only the `1key exec` process that requested the
//     run, or a descendant of it, may use the key (internal/procpeer). This
//     stops a copied key being used elsewhere; it is NOT a sandbox against a
//     same-user process that holds the control token, debugs the agent or
//     (Windows) spoofs its parent (docs/SECURITY.md weakness 11);
//   - it ends when that process exits, when the run is ended, at its expiry,
//     or when 1Key locks; it can carry a request budget and a rate limit.

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"1api.local/core/internal/gateway"
	"1api.local/core/internal/procpeer"
)

// ProcessBinder ties run keys to processes. The default uses the OS tables;
// tests substitute a fake.
type ProcessBinder interface {
	// Owner returns the process that opened the connection described by p.
	Owner(p gateway.Peer) (procpeer.Proc, error)
	// Allowed returns nil when the connection's process is root or a
	// descendant of root.
	Allowed(p gateway.Peer, root procpeer.Proc) error
	// Alive reports whether root is still running.
	Alive(root procpeer.Proc) bool
}

// Strict-mode limits and errors.
const (
	DefaultRunTTL = 12 * time.Hour
	MaxRunTTL     = 7 * 24 * time.Hour
	maxRuns       = 64 // concurrent runs (each may hold several keys)
	maxRunLabel   = 64
)

var (
	ErrStrictUnsupported = errors.New("strict mode (1key exec) is not supported on this operating system yet; use `1key use` instead")
	ErrRunUnknown        = errors.New("no active run with that id. See them with: 1key status")
	ErrRunCaller         = errors.New("could not identify the process asking for a run key; start the agent with `1key exec` from a normal terminal")
	ErrTooManyRuns       = errors.New("too many active runs; end some agents (or `1key lock`) and try again")
)

var runIDRE = regexp.MustCompile(`^run_[0-9a-f]{16}$`)

// ValidRunID reports whether id has the shape StartRun issues.
func ValidRunID(id string) bool { return runIDRE.MatchString(id) }

type osBinder struct{}

func peerAddrs(p gateway.Peer) (netip.AddrPort, netip.AddrPort, error) {
	c, err1 := netip.ParseAddrPort(p.Remote)
	s, err2 := netip.ParseAddrPort(p.Local)
	if err1 != nil || err2 != nil {
		return netip.AddrPort{}, netip.AddrPort{}, procpeer.ErrNotFound
	}
	return c, s, nil
}

// processAddr is the remote address of a connection whose other end the system
// has named (private_linux.go). TCP addresses never look like it.
type processAddr procpeer.Proc

func (processAddr) Network() string  { return "process" }
func (a processAddr) String() string { return fmt.Sprintf("process:%d:%d", a.PID, a.Start) }

// callerPID returns the process at the other end of p.
func callerPID(p gateway.Peer) (int, error) {
	if strings.HasPrefix(p.Remote, "process:") {
		var a processAddr
		if n, err := fmt.Sscanf(p.Remote, "process:%d:%d", &a.PID, &a.Start); n != 2 || err != nil || !procpeer.Alive(procpeer.Proc(a)) {
			return 0, procpeer.ErrNotFound
		}
		return a.PID, nil
	}
	c, s, err := peerAddrs(p)
	if err != nil {
		return 0, err
	}
	return procpeer.OwnerOf(c, s)
}

func (osBinder) Owner(p gateway.Peer) (procpeer.Proc, error) {
	pid, err := callerPID(p)
	if err != nil {
		return procpeer.Proc{}, err
	}
	return procpeer.Info(pid)
}

func (osBinder) Allowed(p gateway.Peer, root procpeer.Proc) error {
	pid, err := callerPID(p)
	if err != nil {
		return err
	}
	ok, err := procpeer.DescendsFrom(pid, root)
	if err != nil {
		return err
	}
	if !ok {
		return procpeer.ErrNotFound
	}
	return nil
}

func (osBinder) Alive(root procpeer.Proc) bool { return procpeer.Alive(root) }

type runKey struct {
	id, keyName, label string
	project            string        // Project.ID, if it was started as one
	session            string        // the agent whose session allowed it, and ends it
	cancel             chan struct{} // shared by the run's keys; closed when the run ends
	root               procpeer.Proc
	created, expires   time.Time
	maxRequests        int64
	perMinute          int
	used               int64
	recent             []time.Time // successful resolves in the last minute
}

// RunRequest asks for run keys for one launched program.
type RunRequest struct {
	Keys        []string      // empty: every active key
	TTL         time.Duration // 0: DefaultRunTTL
	MaxRequests int64         // 0: no budget
	PerMinute   int           // 0: no rate limit
	Label       string        // program name, for status and audit
	Project     string        // Project.ID, or empty
	Session     string        // id of the agent whose session allowed it, or empty
}

// RunResult is returned once to the `1key exec` process. Vars hold run keys
// and base URLs to place in the launched program's environment only.
type RunResult struct {
	RunID     string            `json:"run_id"`
	Vars      map[string]string `json:"vars"`
	Keys      []string          `json:"keys"`
	ExpiresAt string            `json:"expires_at"`
}

// RunStatus is the metadata-only view of an active run.
type RunStatus struct {
	RunID       string `json:"run_id"`
	Label       string `json:"label"`
	Project     string `json:"project,omitempty"`
	Key         string `json:"key"`
	PID         int    `json:"pid"`
	CreatedAt   string `json:"created_at"`
	ExpiresAt   string `json:"expires_at"`
	Used        int64  `json:"used"`
	MaxRequests int64  `json:"max_requests"`
	PerMinute   int    `json:"per_minute"`
}

func cleanLabel(s string) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= maxRunLabel {
			break
		}
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._-+", r) {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "program"
	}
	return b.String()
}

// chooseKeys resolves requested key names (empty: all active keys) and
// rejects two keys that would share one environment variable.
func (s *Service) chooseKeys(ctx context.Context, keys []string) ([]KeyInfo, error) {
	all, err := s.ListKeys(ctx)
	if err != nil {
		return nil, err
	}
	byName := map[string]KeyInfo{}
	for _, k := range all {
		byName[strings.ToLower(k.Name)] = k
	}
	var chosen []KeyInfo
	if len(keys) == 0 {
		for _, k := range all {
			if k.Status == "active" && k.Kind == KindAPI {
				chosen = append(chosen, k)
			}
		}
		if len(chosen) == 0 {
			return nil, errors.New("you have no active keys yet. Add one first: 1key add openai")
		}
	} else {
		for _, n := range keys {
			k, ok := byName[strings.ToLower(n)]
			if !ok {
				return nil, ErrKeyNotFound
			}
			if k.Status != "active" {
				return nil, ErrKeyRevoked
			}
			if k.Kind == KindLogin {
				return nil, ErrIsLogin
			}
			chosen = append(chosen, k)
		}
	}
	seen := map[string]string{}
	for _, k := range chosen {
		v := SpecForKey(k).EnvKey
		if prev, dup := seen[v]; dup {
			return nil, errors.New("keys " + prev + " and " + k.Name + " both use " + v + "; pick one with --key <name>")
		}
		seen[v] = k.Name
	}
	return chosen, nil
}

// StartRun issues in-memory run keys bound to the process that opened the
// control connection `caller` (the `1key exec` process). The program it
// launches, and that program's children, inherit the binding.
func (s *Service) StartRun(ctx context.Context, caller gateway.Peer, req RunRequest, proxyPort int) (RunResult, error) {
	if !procpeer.Supported {
		if _, ok := s.binder.(osBinder); ok {
			return RunResult{}, ErrStrictUnsupported
		}
	}
	if req.TTL < 0 || (req.TTL > 0 && req.TTL < time.Minute) || req.TTL > MaxRunTTL {
		return RunResult{}, errors.New("run expiry must be between 1 minute and 7 days")
	}
	if req.TTL == 0 {
		req.TTL = DefaultRunTTL
	}
	if req.MaxRequests < 0 || req.PerMinute < 0 || req.PerMinute > 100000 {
		return RunResult{}, errors.New("--max-requests and --rate must be 0 (no limit) or positive")
	}
	root, err := s.binder.Owner(caller)
	if err != nil || root.PID <= 0 || root.Start == 0 {
		return RunResult{}, ErrRunCaller
	}
	chosen, err := s.chooseKeys(ctx, req.Keys)
	if err != nil {
		return RunResult{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := s.requireUnlocked()
	if err != nil {
		return RunResult{}, err
	}
	idb := make([]byte, 8)
	if _, err := rand.Read(idb); err != nil {
		return RunResult{}, ErrInternal
	}
	now := s.now()
	label := cleanLabel(req.Label)
	runCancel := make(chan struct{})
	res := RunResult{RunID: "run_" + hex.EncodeToString(idb), Vars: map[string]string{}, ExpiresAt: now.Add(req.TTL).UTC().Format(time.RFC3339)}
	fresh := map[string]*runKey{}
	for _, k := range chosen {
		tok, err := newPlaceholderToken()
		if err != nil {
			return RunResult{}, ErrInternal
		}
		fresh[tokenDigest(tok)] = &runKey{id: res.RunID, keyName: k.Name, label: label, project: req.Project, session: req.Session, root: root, created: now, cancel: runCancel,
			expires: now.Add(req.TTL), maxRequests: req.MaxRequests, perMinute: req.PerMinute}
		spec := SpecForKey(k)
		res.Vars[spec.EnvKey] = tok
		res.Vars[spec.EnvBase] = ProxyBaseURL(proxyPort, k)
		res.Keys = append(res.Keys, k.Name)
	}
	s.pruneDeadRunsHeld(ctx, u)
	if len(s.runIDs()) >= maxRuns {
		return RunResult{}, ErrTooManyRuns
	}
	err = s.st.WriteTx(ctx, func(tx *sql.Tx) error {
		return appendAuditTx(ctx, tx, u.app, s.now, "onekey.run_started", map[string]any{
			"run_id": res.RunID, "label": label, "keys": strings.Join(res.Keys, ","), "pid": root.PID,
			"expires_at": res.ExpiresAt, "max_requests": req.MaxRequests, "per_minute": req.PerMinute})
	})
	if err != nil {
		return RunResult{}, ErrInternal
	}
	s.rmu.Lock()
	if s.runs == nil {
		s.runs = map[string]*runKey{}
	}
	for d, rk := range fresh {
		s.runs[d] = rk
	}
	s.rmu.Unlock()
	return res, nil
}

// EndRun ends a run now. Only the run's own process tree (the `1key exec`
// process) may end it; caller is that control connection.
func (s *Service) EndRun(ctx context.Context, caller gateway.Peer, id string) error {
	if !ValidRunID(id) {
		return ErrRunUnknown
	}
	s.rmu.Lock()
	var root *procpeer.Proc
	for _, rk := range s.runs {
		if rk.id == id {
			r := rk.root
			root = &r
			break
		}
	}
	s.rmu.Unlock()
	if root == nil {
		return ErrRunUnknown
	}
	if s.binder.Allowed(caller, *root) != nil {
		return ErrRunUnknown // same answer: don't reveal other runs
	}
	s.endRun(ctx, id, "ended")
	return nil
}

// EndRunByUser ends any run (dashboard / `1key revoke --run`).
func (s *Service) EndRunByUser(ctx context.Context, id string) error {
	if !ValidRunID(id) || !s.endRun(ctx, id, "revoked_by_user") {
		return ErrRunUnknown
	}
	return nil
}

func (s *Service) endRun(ctx context.Context, id, reason string) bool {
	if !s.dropRun(id) {
		return false
	}
	s.AuditEvent(ctx, "onekey.run_ended", map[string]any{"run_id": id, "reason": reason})
	return true
}

// endRunHeld ends a run while the caller already holds s.mu (read), so it
// audits through u directly instead of re-taking the lock.
func (s *Service) endRunHeld(ctx context.Context, u *unlocked, id, reason string) {
	if !s.dropRun(id) {
		return
	}
	_ = s.st.WriteTx(ctx, func(tx *sql.Tx) error {
		return appendAuditTx(ctx, tx, u.app, s.now, "onekey.run_ended", map[string]any{"run_id": id, "reason": reason})
	})
}

// dropRun removes a run and aborts only that run's in-flight calls.
func (s *Service) dropRun(id string) bool {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	var ch chan struct{}
	for d, rk := range s.runs {
		if rk.id == id {
			delete(s.runs, d)
			ch = rk.cancel
		}
	}
	if ch == nil {
		return false
	}
	close(ch)
	return true
}

// dropRunsForKey ends every run that uses key name (revoke/remove).
func (s *Service) dropRunsForKey(ctx context.Context, u *unlocked, name string) {
	s.rmu.Lock()
	var ids []string
	for _, rk := range s.runs {
		if strings.EqualFold(rk.keyName, name) {
			ids = append(ids, rk.id)
		}
	}
	s.rmu.Unlock()
	for _, id := range ids {
		s.endRunHeld(ctx, u, id, "key_revoked")
	}
}

// runIDs returns the distinct active run ids.
func (s *Service) runIDs() map[string]procpeer.Proc {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	out := map[string]procpeer.Proc{}
	for _, rk := range s.runs {
		out[rk.id] = rk.root
	}
	return out
}

// pruneDeadRunsHeld ends runs whose program exited or whose expiry passed.
// Caller holds s.mu (read or write); OS checks run without rmu held.
func (s *Service) pruneDeadRunsHeld(ctx context.Context, u *unlocked) {
	now := s.now()
	s.rmu.Lock()
	expired := map[string]bool{}
	for _, rk := range s.runs {
		if !now.Before(rk.expires) {
			expired[rk.id] = true
		}
	}
	s.rmu.Unlock()
	for id, root := range s.runIDs() {
		switch {
		case expired[id]:
			s.endRunHeld(ctx, u, id, "expired")
		case !s.binder.Alive(root):
			s.endRunHeld(ctx, u, id, "program_exited")
		}
	}
}

// PruneRuns ends runs whose program exited or expired (status, dashboard).
func (s *Service) PruneRuns(ctx context.Context) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ukd != nil {
		s.pruneDeadRunsHeld(ctx, s.ukd)
	}
}

func (s *Service) clearRuns() {
	s.rmu.Lock()
	closed := map[chan struct{}]bool{}
	for _, rk := range s.runs {
		if !closed[rk.cancel] {
			close(rk.cancel)
			closed[rk.cancel] = true
		}
	}
	s.runs = nil
	s.rmu.Unlock()
}

func (s *Service) runFor(digest string) *runKey {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	return s.runs[digest]
}

func (s *Service) runActive(id string) bool {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	for _, rk := range s.runs {
		if rk.id == id {
			return true
		}
	}
	return false
}

// ListRuns lists active runs (metadata only); call PruneRuns first to drop
// runs whose program has exited.
func (s *Service) ListRuns() []RunStatus {
	now := s.now()
	s.rmu.Lock()
	var out []RunStatus
	for _, rk := range s.runs {
		if !now.Before(rk.expires) {
			continue
		}
		out = append(out, RunStatus{RunID: rk.id, Label: rk.label, Project: rk.project, Key: rk.keyName, PID: rk.root.PID,
			CreatedAt: rk.created.UTC().Format(time.RFC3339), ExpiresAt: rk.expires.UTC().Format(time.RFC3339),
			Used: rk.used, MaxRequests: rk.maxRequests, PerMinute: rk.perMinute})
	}
	s.rmu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt < out[j].CreatedAt || out[i].CreatedAt == out[j].CreatedAt && out[i].Key < out[j].Key
	})
	if out == nil {
		out = []RunStatus{}
	}
	return out
}

// reserve applies the run's budget and rate limit, counting this request.
func (s *Service) refund(rk *runKey, at time.Time) {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	if rk.used > 0 {
		rk.used--
	}
	for i := len(rk.recent) - 1; i >= 0; i-- {
		if rk.recent[i].Equal(at) {
			rk.recent = append(rk.recent[:i], rk.recent[i+1:]...)
			break
		}
	}
}

func (s *Service) reserve(rk *runKey, now time.Time) error {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	if rk.maxRequests > 0 && rk.used >= rk.maxRequests {
		return gateway.ErrLimit
	}
	if rk.perMinute > 0 {
		cut := now.Add(-time.Minute)
		keep := rk.recent[:0]
		for _, t := range rk.recent {
			if t.After(cut) {
				keep = append(keep, t)
			}
		}
		rk.recent = keep
		if len(rk.recent) >= rk.perMinute {
			return gateway.ErrLimit
		}
		rk.recent = append(rk.recent, now)
	}
	rk.used++
	return nil
}

// resolveRun is Resolve for a run key. Caller holds s.mu.RLock.
func (s *Service) resolveRun(ctx context.Context, u *unlocked, route string, rk *runKey) (*gateway.Grant, error) {
	if !strings.EqualFold(route, rk.keyName) {
		return nil, gateway.ErrWrongRoute
	}
	if !s.now().Before(rk.expires) {
		s.endRunHeld(ctx, u, rk.id, "expired")
		return nil, gateway.ErrExpired
	}
	if !s.binder.Alive(rk.root) {
		s.endRunHeld(ctx, u, rk.id, "program_exited")
		return nil, gateway.ErrRevoked
	}
	if rk.session != "" && s.sessionOver(rk.session) {
		s.endRunHeld(ctx, u, rk.id, "session_ended")
		return nil, gateway.ErrRevoked
	}
	peer, ok := gateway.PeerFrom(ctx)
	if !ok || s.binder.Allowed(peer, rk.root) != nil {
		return nil, gateway.ErrWrongProcess
	}
	at := s.now()
	if err := s.reserve(rk, at); err != nil {
		return nil, err
	}
	granted := false
	defer func() {
		if !granted {
			s.refund(rk, at)
		}
	}()
	cancel := s.cancelChan()
	k, use, err := s.openKey(ctx, u, rk.keyName, map[string]any{"run_id": rk.id, "label": rk.label}, func() bool { return s.runActive(rk.id) })
	if err != nil {
		return nil, err
	}
	granted = true
	return &gateway.Grant{KeyName: rk.keyName, Project: "run:" + rk.label, UpstreamHost: k.UpstreamHost, AuthStyle: k.AuthStyle, Secret: s.idle.while(registeringSecret{use}), Cancel: cancel, CancelRun: rk.cancel}, nil
}
