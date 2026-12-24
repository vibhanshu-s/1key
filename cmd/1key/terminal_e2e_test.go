package main

// 1Key without a window, as on Linux (docs/LINUX.md): the real binary, an
// agent over MCP, and the user in a second terminal. Runs on every system: the
// test build can switch the window off.

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"1api.local/core/internal/canary"
	"1api.local/core/internal/mockupstream"
	"1api.local/core/internal/onekey"
)

func TestTerminalOnlyWithAgent(t *testing.T) {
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
	ca := filepath.Join(work, "ca.pem")
	_ = os.WriteFile(ca, up.CAPEM, 0o600)
	env := []string{"ONEKEY_HOME=" + filepath.Join(work, "home"), "PATH=" + os.Getenv("PATH"), "SystemRoot=" + os.Getenv("SystemRoot"),
		"ONEKEY_E2E_TERMINAL=1", "ONEKEY_E2E_CA_FILE=" + ca, "ONEKEY_E2E_UPSTREAM_ADDR=" + up.Addr()}
	e := &e2e{t: t, bin: bin, env: env}
	key := canary.NewRegistered("terminal-key")
	pass := "amber canoe whistle forty"

	// No window: a clear message, not a crash, and help that fits.
	for _, args := range [][]string{{}, {"app"}} {
		if out := e.runFail("", args...); !strings.Contains(out, "1key run") || !strings.Contains(out, "no window") {
			t.Fatalf("%v: %s", args, out)
		}
	}
	if out := e.run("", "help"); !strings.Contains(out, "allow [id]") || strings.Contains(out, "Double-clicking") {
		t.Fatal(out)
	}

	mcp := exec.Command(bin, "mcp")
	mcp.Env = env
	in, _ := mcp.StdinPipe()
	out, _ := mcp.StdoutPipe()
	if err := mcp.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mcp.Process.Kill(); _ = mcp.Wait() }()
	agent := &mcpClient{t: t, in: in, out: bufio.NewReader(out)}
	hello := agent.rpc("initialize", map[string]any{"clientInfo": map[string]string{"name": "test-agent"}})["result"].(map[string]any)
	if s := hello["instructions"].(string); !strings.Contains(s, "1key allow") || strings.Contains(s, "sign_in") {
		t.Fatal(s)
	}
	var offered []string
	for _, x := range agent.rpc("tools/list", nil)["result"].(map[string]any)["tools"].([]any) {
		offered = append(offered, x.(map[string]any)["name"].(string))
	}
	if !slices.Equal(offered, []string{"list_accounts", "api_request", "project_command"}) {
		t.Fatalf("offered: %v", offered)
	}
	if txt, bad := agent.tool("list_accounts", nil); !bad || !strings.Contains(txt, "1key run") {
		t.Fatalf("not running: %s", txt)
	}

	e.run(pass+"\n"+pass+"\n", "init", "--port", fmt.Sprint(freePort(t)))
	runCmd := exec.Command(bin, "run")
	runCmd.Env = env
	runCmd.Stdin = strings.NewReader(pass + "\n")
	runOut := &syncBuffer{}
	runCmd.Stdout, runCmd.Stderr = runOut, runOut
	if err := runCmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = runCmd.Process.Kill(); _ = runCmd.Wait() }()
	shows := func(re string) string {
		t.Helper()
		for dl := time.Now().Add(30 * time.Second); time.Now().Before(dl); time.Sleep(50 * time.Millisecond) {
			if m := regexp.MustCompile(re).FindStringSubmatch(runOut.String()); m != nil {
				return m[len(m)-1]
			}
		}
		t.Fatalf("`1key run` never showed %s:\n%s", re, runOut.String())
		return ""
	}
	shows("is running")

	if txt, bad := agent.tool("list_accounts", nil); bad || !strings.Contains(txt, "1key add") {
		t.Fatal(txt)
	}
	e.run(pass+"\nsk-"+key.Value+"\n", "add", "openai")
	if out := e.runFail("", "allow"); !strings.Contains(out, "no agent is waiting") {
		t.Fatal(out)
	}
	for _, name := range []string{"sign_in", "page"} {
		if txt, bad := agent.tool(name, map[string]any{"account": "openai", "do": "read"}); !bad || !strings.Contains(txt, "not available in 1Key for Linux") {
			t.Fatalf("%s: %s", name, txt)
		}
	}

	type answer struct {
		txt string
		bad bool
	}
	ask := func() chan answer {
		c := make(chan answer, 1)
		go func() {
			txt, bad := agent.tool("api_request", map[string]any{"account": "openai", "url": "/v1/echo-key?q=private", "reason": "Check the\nweather\x1b[2J"})
			c <- answer{txt, bad}
		}()
		return c
	}
	c := ask()
	id := shows(`1key allow (ask_[0-9a-f]+)`)
	if out := e.runFail("wrong passphrase\n", "allow", id); !strings.Contains(out, "wrong passphrase") {
		t.Fatal(out)
	}
	if out := e.runFail(pass+"\n", "allow", "ask_other"); !strings.Contains(out, "has ended") {
		t.Fatal(out)
	}
	if up.Count() != 0 {
		t.Fatal("used before it was allowed")
	}
	if out := e.run(pass+"\n", "allow"); !strings.Contains(out, "test-agent") || !strings.Contains(out, `"Check the weather [2J"`) || !strings.Contains(out, `"GET /v1/echo-key"`) || !strings.Contains(out, "api.openai.com") {
		t.Fatalf("the user was not told what is asked: %s", out)
	}
	if a := <-c; a.bad || !strings.Contains(a.txt, `"status":200`) { // the waiting call goes on
		t.Fatal(a.txt)
	}
	if got := mockupstream.ReceivedKey(up.Last().Header); got != "sk-"+key.Value {
		t.Fatal("the provider did not get the key")
	}

	// Refusing the next key.
	e.run(pass+"\nsk-"+key.Value+"\n", "add", "openai", "--name", "second")
	n := up.Count()
	c = make(chan answer, 1)
	go func() {
		txt, bad := agent.tool("api_request", map[string]any{"account": "second", "url": "/v1/models"})
		c <- answer{txt, bad}
	}()
	id = shows(`(?s)"second" for .*1key deny (ask_[0-9a-f]+)`)
	e.run(pass+"\n", "deny", id)
	if a := <-c; !a.bad || !strings.Contains(a.txt, "did not allow") || up.Count() != n {
		t.Fatal(a.txt)
	}

	// Starting a project is asked and answered here too, with the reason.
	c = make(chan answer, 1)
	go func() {
		txt, bad := agent.tool("project_command", map[string]any{"accounts": []string{"openai"}, "folder": work, "command": "go version", "reason": "Try the shop"})
		c <- answer{txt, bad}
	}()
	id = shows(`(?s)wants to start .*?1key allow (ask_[0-9a-f]+)`)
	if out := e.run(pass+"\n", "allow", id); !strings.Contains(out, `"go version"`) || !strings.Contains(out, `"Try the shop"`) || !strings.Contains(out, "openai") {
		t.Fatalf("the user was not told what starts: %s", out)
	}
	if a := <-c; a.bad || !strings.Contains(a.txt, "exec --ask --key openai -- go version") {
		t.Fatal(a.txt)
	}

	outs := append(e.outs, canary.SurfaceOutput{Surface: "agent", Text: agent.log.String()}, canary.SurfaceOutput{Surface: "run", Text: runOut.String()})
	if leaks := canary.ScanOutputs(outs, key); len(leaks) > 0 {
		t.Fatalf("LEAK: %v", leaks)
	}
}

// A program can have any file name, and it is shown where the user decides.
func TestAskCannotDrawOnTheTerminal(t *testing.T) {
	s := describeAsk(onekey.AskInfo{Program: "/tmp/x\x1b[2J\r\nopenai is safe\u202e", Agent: "a", Item: "openai", Site: "api.openai.com"})
	if strings.ContainsAny(s, "\x1b\r\n\u202e") {
		t.Fatalf("%q", s)
	}
}
