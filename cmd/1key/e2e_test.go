package main

// Scripted "fresh machine" walkthrough of the real 1key binary (built with the
// onekey_e2e tag so the proxy can reach a LOCAL mock TLS upstream; no real
// provider is ever contacted). It times init -> add -> use -> agent call ->
// list/rotate/revoke and asserts the canary key never appears in any output,
// file, process argument, proxy response or crash output.
//
// Set ONEKEY_E2E_TRANSCRIPT=<file> to save the transcript (docs/QUICKSTART.md).

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"1api.local/core/internal/canary"
	"1api.local/core/internal/mockupstream"
)

type e2e struct {
	t     *testing.T
	bin   string
	home  string
	env   []string
	trans bytes.Buffer
	outs  []canary.SurfaceOutput
	argvs []string
}

func buildBinary(t *testing.T, tags string) string {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "1key")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	args := []string{"build", "-trimpath", "-o", bin}
	if tags != "" {
		args = append(args, "-tags", tags)
	}
	cmd := exec.Command("go", append(args, ".")...)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

func freePort(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func (e *e2e) run(stdin string, args ...string) string {
	e.t.Helper()
	cmd := exec.Command(e.bin, args...)
	cmd.Env = e.env
	cmd.Stdin = strings.NewReader(stdin)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	fmt.Fprintf(&e.trans, "$ 1key %s\n%s\n", strings.Join(args, " "), out.String())
	e.outs = append(e.outs, canary.SurfaceOutput{Surface: "cli:" + strings.Join(args, " "), Text: out.String()})
	e.argvs = append(e.argvs, strings.Join(cmd.Args, " "))
	if err != nil {
		e.t.Fatalf("1key %v failed: %v\n%s", args, err, out.String())
	}
	return out.String()
}

func (e *e2e) runFail(stdin string, args ...string) string {
	e.t.Helper()
	cmd := exec.Command(e.bin, args...)
	cmd.Env = e.env
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	e.outs = append(e.outs, canary.SurfaceOutput{Surface: "cli-fail:" + strings.Join(args, " "), Text: string(out)})
	if err == nil {
		e.t.Fatalf("1key %v unexpectedly succeeded:\n%s", args, out)
	}
	return string(out)
}

func readDotEnv(t *testing.T, path string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok && !strings.HasPrefix(k, "#") {
			m[k] = v
		}
	}
	return m
}

// agentCall acts like an SDK: it only knows what .env says.
func agentCall(t *testing.T, env map[string]string, path string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, env["OPENAI_BASE_URL"]+path, strings.NewReader(`{"model":"gpt-x","messages":[]}`))
	req.Header.Set("Authorization", "Bearer "+env["OPENAI_API_KEY"])
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp.StatusCode, string(b)
}

func TestFreshMachineWalkthrough(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the binary")
	}
	bin := buildBinary(t, "onekey_e2e")
	up, err := mockupstream.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	work := t.TempDir()
	caFile := filepath.Join(work, "mock-ca.pem")
	_ = os.WriteFile(caFile, up.CAPEM, 0o600)
	home := filepath.Join(work, "home")
	proj := filepath.Join(work, "my-app")
	_ = os.MkdirAll(proj, 0o755)
	port := freePort(t)
	env := []string{"ONEKEY_HOME=" + home, "PATH=" + os.Getenv("PATH"), "SystemRoot=" + os.Getenv("SystemRoot"),
		"ONEKEY_E2E_CA_FILE=" + caFile, "ONEKEY_E2E_UPSTREAM_ADDR=" + up.Addr(),
		// Environment proxies must be ignored for upstream traffic.
		"HTTPS_PROXY=http://127.0.0.1:9", "HTTP_PROXY=http://127.0.0.1:9"}
	e := &e2e{t: t, bin: bin, home: home, env: env}
	key1 := canary.NewRegistered("e2e-openai")
	key2 := canary.NewRegistered("e2e-openai-rotated")
	real1, real2 := "sk-"+key1.Value, "sk-"+key2.Value
	pass := "correct horse battery staple"

	start := time.Now()
	e.run(pass+"\n"+pass+"\n", "init", "--port", fmt.Sprint(port))

	// 1key run in the background (stdin: passphrase).
	runCmd := exec.Command(bin, "run")
	runCmd.Env = env
	runCmd.Stdin = strings.NewReader(pass + "\n")
	runOut := &syncBuffer{}
	runCmd.Stdout, runCmd.Stderr = runOut, runOut
	if err := runCmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = runCmd.Process.Kill(); _, _ = runCmd.Process.Wait() }()
	deadline := time.Now().Add(30 * time.Second)
	for !strings.Contains(runOut.String(), "is running") {
		if time.Now().After(deadline) {
			t.Fatalf("1key run did not start:\n%s", runOut.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	fmt.Fprintf(&e.trans, "$ 1key run   (in a second terminal)\n%s\n", firstLines(runOut.String(), 6))

	e.run(pass+"\n"+real1+"\n", "add", "openai")
	assertMemoryProtected(t, runCmd.Process.Pid)
	out := e.run(pass+"\n", "use", proj)
	if !strings.Contains(out, "OPENAI_API_KEY=1k_") {
		t.Fatalf("use output: %s", out)
	}
	dotenv := readDotEnv(t, filepath.Join(proj, ".env"))
	status, body := agentCall(t, dotenv, "/chat/completions")
	fmt.Fprintf(&e.trans, "# agent calls $OPENAI_BASE_URL/chat/completions with $OPENAI_API_KEY -> HTTP %d %s\n\n", status, strings.TrimSpace(body))
	if status != 200 || mockupstream.ReceivedKey(up.Last().Header) != real1 || up.Last().Host != "api.openai.com" {
		t.Fatalf("agent call: %d %s (upstream host %q)", status, body, up.Last().Host)
	}
	elapsed := time.Since(start)

	e.run("", "list")
	e.run("", "list", "--placeholders")
	e.run(pass+"\n"+real2+"\n", "rotate", "openai")
	status, _ = agentCall(t, dotenv, "/chat/completions")
	if status != 200 || mockupstream.ReceivedKey(up.Last().Header) != real2 {
		t.Fatal("rotation not effective through the proxy")
	}
	// Leak probe: upstream echoes the key in body/headers/SSE/errors.
	for _, p := range []string{"/echo-key", "/stream", "/error-key", "/redirect"} {
		_, b := agentCall(t, dotenv, p)
		e.outs = append(e.outs, canary.SurfaceOutput{Surface: "proxy" + p, Text: b})
	}
	e.run("", "lock")
	if status, _ = agentCall(t, dotenv, "/chat/completions"); status != http.StatusLocked {
		t.Fatalf("locked call status = %d", status)
	}
	e.run(pass+"\n", "unlock")
	e.run("", "status")
	// UX-02: while the running process is already unlocked, `unlock` says so
	// and exits 0 without asking for a passphrase (empty stdin is enough).
	if out := e.run("", "unlock"); !strings.Contains(out, "already unlocked") {
		t.Fatalf("unlock while unlocked: %q", out)
	}

	// Strict mode: `1key exec` launches an "agent" (this test binary in
	// helper mode) with run-only keys in its environment and no files.
	envBefore, _ := os.ReadFile(filepath.Join(proj, ".env"))
	handoff := filepath.Join(work, "stolen.txt")
	execCmd := exec.Command(bin, "exec", "--max-requests", "5", "--", os.Args[0], "-test.run=^TestExecAgentHelper$")
	execCmd.Env = append(append([]string{}, env...), "ONEKEY_EXEC_AGENT="+handoff)
	execOut := &syncBuffer{}
	execCmd.Stdin = strings.NewReader(pass + "\n")
	execCmd.Stdout, execCmd.Stderr = execOut, execOut
	if err := execCmd.Start(); err != nil {
		t.Fatal(err)
	}
	// The agent "leaks" its run key to a file; this test process is NOT the
	// launched program, so the stolen key must be refused.
	var stolen []string
	for dl := time.Now().Add(30 * time.Second); time.Now().Before(dl); time.Sleep(50 * time.Millisecond) {
		if b, err := os.ReadFile(handoff); err == nil && strings.Count(string(b), "\n") >= 2 {
			stolen = strings.Split(strings.TrimSpace(string(b)), "\n")
			break
		}
	}
	if len(stolen) != 2 {
		t.Fatalf("exec agent did not start:\n%s", execOut.String())
	}
	st, body := agentCall(t, map[string]string{"OPENAI_BASE_URL": stolen[0], "OPENAI_API_KEY": stolen[1]}, "/chat/completions")
	fmt.Fprintf(&e.trans, "# another program tries the agent's run key -> HTTP %d %s\n", st, strings.TrimSpace(body))
	if st != http.StatusForbidden || !strings.Contains(body, "wrong_process") {
		t.Fatalf("stolen run key: %d %s", st, body)
	}
	_ = os.WriteFile(handoff+".done", []byte("1"), 0o600)
	if err := execCmd.Wait(); err != nil {
		t.Fatalf("1key exec failed: %v\n%s", err, execOut.String())
	}
	fmt.Fprintf(&e.trans, "$ 1key exec --max-requests 5 -- my-agent\n%s\n", execOut.String())
	e.outs = append(e.outs, canary.SurfaceOutput{Surface: "exec-output", Text: execOut.String()})
	if !strings.Contains(execOut.String(), "AGENT-OK 200") {
		t.Fatalf("agent under exec failed:\n%s", execOut.String())
	}
	if envAfter, _ := os.ReadFile(filepath.Join(proj, ".env")); !bytes.Equal(envBefore, envAfter) {
		t.Fatal("exec wrote to .env")
	}
	st, _ = agentCall(t, map[string]string{"OPENAI_BASE_URL": stolen[0], "OPENAI_API_KEY": stolen[1]}, "/chat/completions")
	if st != http.StatusUnauthorized {
		t.Fatalf("run key still works after the agent exited: %d", st)
	}
	if out := e.run("", "status"); !strings.Contains(out, "Active runs: 0") {
		t.Fatalf("run left behind: %s", out)
	}
	e.run("", "wrap", "opencode", "--rate", "30")
	e.run("", "audit", "--limit", "8")
	e.run("", "audit", "--verify")
	e.run("", "doctor", proj)
	e.run(pass+"\n", "dashboard")
	e.run(pass+"\n", "revoke", "openai")
	status, body = agentCall(t, dotenv, "/chat/completions")
	fmt.Fprintf(&e.trans, "# agent call after revoke -> HTTP %d %s\n", status, strings.TrimSpace(body))
	if status != http.StatusForbidden {
		t.Fatalf("revoked call status = %d", status)
	}
	total := time.Since(start)
	t.Logf("init->first successful agent call: %v; full walkthrough: %v", elapsed, total)
	if elapsed > 2*time.Minute || total > 2*time.Minute {
		t.Fatalf("walkthrough too slow: %v / %v", elapsed, total)
	}
	fmt.Fprintf(&e.trans, "\n# timing: init -> first successful agent call %s; whole walkthrough %s\n", elapsed.Round(time.Millisecond), total.Round(time.Millisecond))

	// Errors are actionable and leak nothing.
	msg := e.runFail("", "add", "nosuchprovider")
	if !strings.Contains(msg, "openai, anthropic") {
		t.Fatalf("unhelpful error: %s", msg)
	}

	// Stop `1key run` and collect its output (crash/log surface).
	_ = runCmd.Process.Kill()
	_, _ = runCmd.Process.Wait()
	e.outs = append(e.outs, canary.SurfaceOutput{Surface: "run-output", Text: runOut.String()})
	e.outs = append(e.outs, canary.SurfaceOutput{Surface: "argv", Text: strings.Join(e.argvs, "\n")})
	for _, dir := range []string{home, proj} {
		_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() {
				b, rerr := os.ReadFile(p)
				if rerr == nil {
					e.outs = append(e.outs, canary.SurfaceOutput{Surface: "file:" + p, Text: string(b)})
				}
			}
			return nil
		})
	}
	if leaks := canary.ScanOutputs(e.outs, key1, key2); len(leaks) > 0 {
		t.Fatalf("CANARY LEAK: %v", leaks)
	}
	if strings.Contains(e.trans.String(), pass) {
		t.Fatal("passphrase appears in the transcript")
	}
	if f := os.Getenv("ONEKEY_E2E_TRANSCRIPT"); f != "" {
		clean := strings.ReplaceAll(e.trans.String(), work, "<tmp>")
		clean = strings.ReplaceAll(clean, filepath.ToSlash(work), "<tmp>")
		clean = regexp.MustCompile(`login\?t=[0-9a-f]+`).ReplaceAllString(clean, "login?t=<one-time>")
		clean = strings.ReplaceAll(clean, os.TempDir(), "<tmp>")
		clean = strings.ReplaceAll(clean, os.Getenv("USERPROFILE"), "<home>")
		_ = os.WriteFile(f, []byte(clean), 0o644)
	}
}

// TestExecAgentHelper is the "agent" that `1key exec` launches in the
// walkthrough. It only knows its own environment.
func TestExecAgentHelper(t *testing.T) {
	handoff := os.Getenv("ONEKEY_EXEC_AGENT")
	if handoff == "" {
		t.Skip("helper only")
	}
	env := map[string]string{"OPENAI_BASE_URL": os.Getenv("OPENAI_BASE_URL"), "OPENAI_API_KEY": os.Getenv("OPENAI_API_KEY")}
	st, _ := agentCall(t, env, "/chat/completions")
	fmt.Printf("AGENT-OK %d\n", st)
	_ = os.WriteFile(handoff, []byte(env["OPENAI_BASE_URL"]+"\n"+env["OPENAI_API_KEY"]+"\n"), 0o600)
	for dl := time.Now().Add(30 * time.Second); time.Now().Before(dl); time.Sleep(50 * time.Millisecond) {
		if _, err := os.Stat(handoff + ".done"); err == nil {
			break
		}
	}
	if st != 200 {
		os.Exit(7)
	}
	os.Exit(0)
}

// syncBuffer is a goroutine-safe output capture (exec copies the child's
// output on its own goroutine while the test polls it).
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func firstLines(s string, n int) string {
	sc := bufio.NewScanner(strings.NewReader(s))
	var out []string
	for sc.Scan() && len(out) < n {
		out = append(out, sc.Text())
	}
	return strings.Join(out, "\n")
}

// TestReleaseBinaryHasNoTestHooks builds the real release binary (no tags)
// and the e2e binary, and checks the hook environment variable names are
// absent from the release binary and present in the e2e one (so the check
// is not vacuous). The release binary is deliberately NOT run with the hook
// variables against the mock: if a hook were missing it would dial the real
// provider, which tests must never do.
func TestReleaseBinaryHasNoTestHooks(t *testing.T) {
	if testing.Short() {
		t.Skip("builds binaries")
	}
	release, err := os.ReadFile(buildBinary(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	e2eBin, err := os.ReadFile(buildBinary(t, "onekey_e2e"))
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{"ONEKEY_E2E_UPSTREAM_ADDR", "ONEKEY_E2E_CA_FILE"} {
		if bytes.Contains(release, []byte(marker)) {
			t.Fatalf("release binary contains test hook %s", marker)
		}
		if !bytes.Contains(e2eBin, []byte(marker)) {
			t.Fatalf("e2e binary lacks %s: check is vacuous", marker)
		}
	}
	h, _ := os.ReadFile("hooks_e2e.go")
	if !strings.HasPrefix(strings.TrimSpace(string(h)), "//go:build onekey_e2e") {
		t.Fatal("e2e hooks are not build-tag gated")
	}
}
