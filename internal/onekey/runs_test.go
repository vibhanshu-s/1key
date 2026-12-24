package onekey

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"1api.local/core/internal/canary"
	"1api.local/core/internal/gateway"
	"1api.local/core/internal/mockupstream"
	"1api.local/core/internal/procpeer"
)

// fakeBinder lets tests decide which process "opened" a connection.
type fakeBinder struct {
	mu       sync.Mutex
	owner    procpeer.Proc
	ownerErr error
	allowed  bool
	alive    bool
	dead     map[uint32]bool // PIDs that ended although the rest is alive
}

func (f *fakeBinder) Owner(gateway.Peer) (procpeer.Proc, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.owner, f.ownerErr
}
func (f *fakeBinder) Allowed(gateway.Peer, procpeer.Proc) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.allowed {
		return procpeer.ErrNotFound
	}
	return nil
}
func (f *fakeBinder) Alive(p procpeer.Proc) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.alive && !f.dead[uint32(p.PID)]
}
func (f *fakeBinder) set(allowed, alive bool) {
	f.mu.Lock()
	f.allowed, f.alive = allowed, alive
	f.mu.Unlock()
}

var testPeer = gateway.Peer{Remote: "127.0.0.1:50000", Local: "127.0.0.1:4777"}

func callProxy(t *testing.T, base, tok string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, base+"/chat/completions", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func fakeStack(t *testing.T) (*stack, *fakeBinder, *clock, canary.Canary) {
	t.Helper()
	s := newStack(t)
	fb := &fakeBinder{owner: procpeer.Proc{PID: 4242, PPID: 1, Start: 99}, allowed: true, alive: true}
	s.svc.binder = fb
	cn := canary.NewRegistered("run-openai")
	if _, err := s.svc.AddKey(context.Background(), AddKeyRequest{Name: "openai", Provider: "openai", Secret: fakeKey(cn)}); err != nil {
		t.Fatal(err)
	}
	c := &clock{t: time.Now()}
	s.svc.now = c.now
	return s, fb, c, cn
}

func TestRunKeyLifecycleAndLimits(t *testing.T) {
	ctx := context.Background()
	s, fb, c, cn := fakeStack(t)
	res, err := s.svc.StartRun(ctx, testPeer, RunRequest{MaxRequests: 3, PerMinute: 2, Label: "agent"}, s.port)
	if err != nil {
		t.Fatal(err)
	}
	tok, base := res.Vars["OPENAI_API_KEY"], res.Vars["OPENAI_BASE_URL"]
	if !IsPlaceholderShape(tok) || !strings.Contains(base, "/openai") {
		t.Fatalf("vars %+v", res.Vars)
	}
	// Run keys never reach the datastore.
	ps, _ := s.svc.ListPlaceholders(ctx)
	if len(ps) != 0 {
		t.Fatalf("run key stored as placeholder: %+v", ps)
	}
	if st, _ := s.svc.Status(ctx); st.Runs != 1 {
		t.Fatalf("status runs = %d", st.Runs)
	}

	if code, body := callProxy(t, base, tok); code != 200 {
		t.Fatalf("first call %d %s", code, body)
	}
	if mockupstream.ReceivedKey(s.up.Last().Header) != "sk-"+cn.Value {
		t.Fatal("upstream did not get the real key")
	}
	// Another process holding the token is refused.
	fb.set(false, true)
	if code, body := callProxy(t, base, tok); code != 403 || !strings.Contains(body, "wrong_process") {
		t.Fatalf("wrong process: %d %s", code, body)
	}
	fb.set(true, true)
	// Rate limit: 2/min.
	if code, _ := callProxy(t, base, tok); code != 200 {
		t.Fatalf("second call %d", code)
	}
	if code, body := callProxy(t, base, tok); code != 429 || !strings.Contains(body, "limit_reached") {
		t.Fatalf("rate: %d %s", code, body)
	}
	c.t = c.t.Add(61 * time.Second)
	if code, _ := callProxy(t, base, tok); code != 200 {
		t.Fatalf("after window %d", code)
	}
	// Budget: 3 total.
	c.t = c.t.Add(61 * time.Second)
	if code, body := callProxy(t, base, tok); code != 429 {
		t.Fatalf("budget: %d %s", code, body)
	}
	runs := s.svc.ListRuns()
	if len(runs) != 1 || runs[0].Used != 3 || runs[0].PID != 4242 || runs[0].Label != "agent" {
		t.Fatalf("runs %+v", runs)
	}
	// Ending from another process is refused; from the owner it works.
	fb.set(false, true)
	if err := s.svc.EndRun(ctx, testPeer, res.RunID); !errors.Is(err, ErrRunUnknown) {
		t.Fatalf("foreign end: %v", err)
	}
	fb.set(true, true)
	if err := s.svc.EndRun(ctx, testPeer, res.RunID); err != nil {
		t.Fatal(err)
	}
	if code, _ := callProxy(t, base, tok); code != 401 {
		t.Fatalf("after end: %d", code)
	}
	// Audit: started, used (with run id), ended; nothing secret.
	aud, _ := s.svc.Audit(ctx, 200)
	ab, _ := json.Marshal(aud)
	for _, ev := range []string{"onekey.run_started", "onekey.run_ended", `"run_id":"` + res.RunID} {
		if !strings.Contains(string(ab), ev) {
			t.Fatalf("audit missing %s", ev)
		}
	}
	if strings.Contains(string(ab), tok) || strings.Contains(string(ab), cn.Value) {
		t.Fatal("audit holds run key or real key")
	}
	if n, err := s.svc.VerifyAudit(ctx); err != nil || n == 0 {
		t.Fatalf("verify %d %v", n, err)
	}
	// The run key is not in the database file either.
	db, _ := os.ReadFile(filepath.Join(s.svc.DataDir(), DBFileName))
	if bytes.Contains(db, []byte(tok)) || bytes.Contains(db, []byte(tokenDigest(tok))) {
		t.Fatal("run key reached the datastore")
	}
}

func TestRunKeyEndsWithProgramExpiryLockAndRevoke(t *testing.T) {
	ctx := context.Background()
	s, fb, c, _ := fakeStack(t)
	start := func() (string, string) {
		res, err := s.svc.StartRun(ctx, testPeer, RunRequest{TTL: time.Hour}, s.port)
		if err != nil {
			t.Fatal(err)
		}
		return res.Vars["OPENAI_API_KEY"], res.Vars["OPENAI_BASE_URL"]
	}
	// Program exited.
	tok, base := start()
	fb.set(true, false)
	if code, _ := callProxy(t, base, tok); code != 403 {
		t.Fatalf("dead root: %d", code)
	}
	if len(s.svc.ListRuns()) != 0 {
		t.Fatal("run kept after program exit")
	}
	fb.set(true, true)
	// Expiry.
	tok, base = start()
	c.t = c.t.Add(2 * time.Hour)
	if code, body := callProxy(t, base, tok); code != 401 || !strings.Contains(body, "expired") {
		t.Fatalf("expired: %d %s", code, body)
	}
	// Lock wipes runs.
	tok, base = start()
	s.svc.Lock()
	if err := s.svc.Unlock(ctx, []byte(testPass)); err != nil {
		t.Fatal(err)
	}
	if code, _ := callProxy(t, base, tok); code != 401 {
		t.Fatalf("after lock: %d", code)
	}
	// Wrong route answers like an unknown key.
	tok, base = start()
	if code, _ := callProxy(t, strings.Replace(base, "/openai", "/other", 1), tok); code != 401 && code != 404 {
		t.Fatalf("wrong route: %d", code)
	}
	// User revoke of the run, then key revoke.
	runs := s.svc.ListRuns()
	if err := s.svc.EndRunByUser(ctx, runs[0].RunID); err != nil {
		t.Fatal(err)
	}
	if code, _ := callProxy(t, base, tok); code != 401 {
		t.Fatalf("after user revoke: %d", code)
	}
	tok, base = start()
	if err := s.svc.RevokeKey(ctx, "openai"); err != nil {
		t.Fatal(err)
	}
	if len(s.svc.ListRuns()) != 0 {
		t.Fatal("revoking the key left its run listed")
	}
	// Revoking the key also ends its runs, so the run key is now unknown.
	if code, _ := callProxy(t, base, tok); code != 401 {
		t.Fatalf("after key revoke: %d", code)
	}
}

func TestStartRunValidation(t *testing.T) {
	ctx := context.Background()
	s, fb, _, _ := fakeStack(t)
	fb.mu.Lock()
	fb.ownerErr = procpeer.ErrNotFound
	fb.mu.Unlock()
	if _, err := s.svc.StartRun(ctx, testPeer, RunRequest{}, s.port); !errors.Is(err, ErrRunCaller) {
		t.Fatalf("unknown caller: %v", err)
	}
	fb.mu.Lock()
	fb.ownerErr = nil
	fb.mu.Unlock()
	for _, r := range []RunRequest{{TTL: -1}, {TTL: 8 * 24 * time.Hour}, {MaxRequests: -1}, {PerMinute: -1}, {Keys: []string{"nope"}}} {
		if _, err := s.svc.StartRun(ctx, testPeer, r, s.port); err == nil {
			t.Fatalf("accepted %+v", r)
		}
	}
	s.svc.Lock()
	if _, err := s.svc.StartRun(ctx, testPeer, RunRequest{}, s.port); !errors.Is(err, ErrLocked) {
		t.Fatalf("locked: %v", err)
	}
	if got := cleanLabel("../evil\n$(x)"); got != "..evilx" {
		t.Fatalf("label %q", got)
	}
}

func TestRunsAPIIsCLIOnlyForStart(t *testing.T) {
	s, _, _, _ := fakeStack(t)
	do := func(path string, body any, bearer bool) int {
		b, _ := json.Marshal(body)
		u := s.ctlSrv.URL + "/api/" + path
		if !bearer {
			u = s.ctlSrv.URL + s.ctl.prefix + "api/" + path
		}
		req, _ := http.NewRequest(http.MethodPost, u, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		if bearer {
			req.Header.Set("Authorization", "Bearer "+s.ctlTok)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	// The control token alone cannot start a run: that needs the passphrase.
	if code := do("runs", map[string]any{}, true); code != 403 {
		t.Fatalf("start with only the control token: %d", code)
	}
	cl := controlClient(t, s, testPass)
	if err := cl.Do(context.Background(), http.MethodPost, "runs", map[string]any{}, nil); err != nil {
		t.Fatalf("CLI start: %v", err)
	}
	if code := do("runs", map[string]any{}, false); code != 401 {
		t.Fatalf("no-session start: %d", code)
	}
	if err := cl.Do(context.Background(), http.MethodPost, "runs", map[string]any{"ttl_seconds": int64(1) << 60}, nil); err == nil || !strings.Contains(err.Error(), "7 days") {
		t.Fatalf("overflow ttl: %v", err)
	}
}

// ---- real OS process binding ----

func TestRunKeyChildHelper(t *testing.T) {
	if os.Getenv("ONEKEY_HELPER_WAIT") != "" {
		_, _ = io.Copy(io.Discard, os.Stdin) // stay alive until the parent closes stdin
		os.Exit(0)
	}
	base, tok := os.Getenv("ONEKEY_HELPER_BASE"), os.Getenv("ONEKEY_HELPER_TOKEN")
	if base == "" {
		t.Skip("helper only")
	}
	req, _ := http.NewRequest(http.MethodPost, base+"/chat/completions", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		os.Exit(90)
	}
	resp.Body.Close()
	os.Exit(resp.StatusCode / 10) // 200 -> 20, 403 -> 40
}

// TestRunKeyRealProcessBinding uses the real OS tables: this test process
// asks for the run (it is the root, like `1key exec`), and a child process it
// launches may use the key.
func TestRunKeyRealProcessBinding(t *testing.T) {
	if !procpeer.Supported {
		t.Skip("strict mode unsupported on this OS (fails closed: see TestStartRunUnsupportedFailsClosed)")
	}
	ctx := context.Background()
	s := newStack(t)
	cn := canary.NewRegistered("run-real")
	if _, err := s.svc.AddKey(ctx, AddKeyRequest{Name: "openai", Provider: "openai", Secret: fakeKey(cn)}); err != nil {
		t.Fatal(err)
	}
	cl := controlClient(t, s, testPass)
	var err error
	var res RunResult
	if err := cl.Do(ctx, http.MethodPost, "runs", map[string]any{"label": "real"}, &res); err != nil {
		t.Fatal(err)
	}
	runs := s.svc.ListRuns()
	if len(runs) != 1 || runs[0].PID != os.Getpid() {
		t.Fatalf("root should be this process: %+v", runs)
	}
	tok, base := res.Vars["OPENAI_API_KEY"], res.Vars["OPENAI_BASE_URL"]
	if code, body := callProxy(t, base, tok); code != 200 {
		t.Fatalf("root call %d %s", code, body)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestRunKeyChildHelper$")
	cmd.Env = append(os.Environ(), "ONEKEY_HELPER_BASE="+base, "ONEKEY_HELPER_TOKEN="+tok)
	err = cmd.Run()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 20 {
		t.Fatalf("child should be allowed: %v", err)
	}
	// End the run from this process; then even the child is refused.
	if err := cl.Do(ctx, http.MethodPost, "runs/"+res.RunID+"/end", nil, nil); err != nil {
		t.Fatal(err)
	}
	if code, _ := callProxy(t, base, tok); code != 401 {
		t.Fatalf("after end %d", code)
	}
}

// TestRunKeyRealForeignProcessRefused: a run bound to a CHILD process (as
// root) must refuse calls from this parent process, using real OS tables.
func TestRunKeyRealForeignProcessRefused(t *testing.T) {
	if !procpeer.Supported {
		t.Skip("unsupported OS")
	}
	ctx := context.Background()
	s := newStack(t)
	cn := canary.NewRegistered("run-foreign")
	if _, err := s.svc.AddKey(ctx, AddKeyRequest{Name: "openai", Provider: "openai", Secret: fakeKey(cn)}); err != nil {
		t.Fatal(err)
	}
	// Start a long-lived child to act as the run's root.
	cmd := exec.Command(os.Args[0], "-test.run=^TestRunKeyChildHelper$")
	cmd.Env = append(os.Environ(), "ONEKEY_HELPER_WAIT=1")
	stdin, _ := cmd.StdinPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { stdin.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	child, err := procpeer.Info(cmd.Process.Pid)
	if err != nil {
		t.Fatalf("child process not visible: %v", err)
	}
	s.svc.binder = rootOverride{root: child}
	res, err := s.svc.StartRun(ctx, testPeer, RunRequest{}, s.port)
	if err != nil {
		t.Fatal(err)
	}
	code, body := callProxy(t, res.Vars["OPENAI_BASE_URL"], res.Vars["OPENAI_API_KEY"])
	if code != 403 && code != 401 {
		t.Fatalf("parent process must be refused: %d %s", code, body)
	}
	if mockupstream.ReceivedKey(s.up.Last().Header) == "sk-"+cn.Value {
		t.Fatal("real key forwarded for a foreign process")
	}
}

// rootOverride uses the real OS checks but pins the run's root.
type rootOverride struct{ root procpeer.Proc }

func (r rootOverride) Owner(gateway.Peer) (procpeer.Proc, error) { return r.root, nil }
func (r rootOverride) Allowed(p gateway.Peer, root procpeer.Proc) error {
	return osBinder{}.Allowed(p, root)
}
func (r rootOverride) Alive(root procpeer.Proc) bool { return true }

// Review MF2: ending one run stops only that run's in-flight calls.
func TestEndingOneRunLeavesOtherStreamsAlone(t *testing.T) {
	ctx := context.Background()
	s, _, _, _ := fakeStack(t)
	open := func() (string, *http.Response) {
		res, err := s.svc.StartRun(ctx, testPeer, RunRequest{}, s.port)
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest(http.MethodGet, res.Vars["OPENAI_BASE_URL"]+"/slow", nil)
		req.Header.Set("Authorization", "Bearer "+res.Vars["OPENAI_API_KEY"])
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("open stream: %v", err)
		}
		buf := make([]byte, 16)
		if _, err := resp.Body.Read(buf); err != nil {
			t.Fatal(err)
		}
		return res.RunID, resp
	}
	idA, a := open()
	_, b := open()
	defer a.Body.Close()
	defer b.Body.Close()
	bDone := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, b.Body); close(bDone) }()
	start := time.Now()
	if err := s.svc.EndRunByUser(ctx, idA); err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, a.Body)
	if time.Since(start) > 5*time.Second {
		t.Fatal("ending run A did not stop its stream")
	}
	select {
	case <-bDone:
		t.Fatal("ending run A cut off run B's stream")
	case <-time.After(700 * time.Millisecond):
	}
	s.svc.Lock() // lock still stops everything
	select {
	case <-bDone:
	case <-time.After(5 * time.Second):
		t.Fatal("lock did not stop run B")
	}
}

// Review MF3/MF5 and TTL bounds.
func TestDeadRunsPrunedAndIDsValidated(t *testing.T) {
	ctx := context.Background()
	s, fb, _, _ := fakeStack(t)
	if _, err := s.svc.StartRun(ctx, testPeer, RunRequest{}, s.port); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.svc.Status(ctx); st.Runs != 1 {
		t.Fatalf("runs=%d", st.Runs)
	}
	fb.set(true, false) // the program died without ending its run
	if st, _ := s.svc.Status(ctx); st.Runs != 0 {
		t.Fatalf("dead run still counted: %d", st.Runs)
	}
	aud, _ := s.svc.Audit(ctx, 50)
	ab, _ := json.Marshal(aud)
	if !strings.Contains(string(ab), "program_exited") {
		t.Fatal("no program_exited audit")
	}
	fb.set(true, true)
	// Run count is per run, not per key; the cap is enforced.
	for i := 0; i < maxRuns; i++ {
		if _, err := s.svc.StartRun(ctx, testPeer, RunRequest{}, s.port); err != nil {
			t.Fatalf("run %d: %v", i, err)
		}
	}
	if _, err := s.svc.StartRun(ctx, testPeer, RunRequest{}, s.port); !errors.Is(err, ErrTooManyRuns) {
		t.Fatalf("cap: %v", err)
	}
	for _, id := range []string{"", "run_x", "x/../../lock", "run_0123456789ABCDEF", "run_0123456789abcdef/"} {
		if ValidRunID(id) {
			t.Fatalf("accepted %q", id)
		}
		if err := s.svc.EndRunByUser(ctx, id); !errors.Is(err, ErrRunUnknown) {
			t.Fatalf("%q: %v", id, err)
		}
	}
	if _, err := s.svc.StartRun(ctx, testPeer, RunRequest{TTL: 30 * time.Second}, s.port); err == nil {
		t.Fatal("accepted sub-minute expiry")
	}
}
