package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"1api.local/core/internal/mockupstream"
	"1api.local/core/internal/ptytest"
)

// TestRecordScreens writes what the menu shows, with example data, for the
// website and the video. It runs only when it is told where to:
//
//	ONEKEY_RECORD=<folder> go test -tags onekey_e2e ./cmd/1key -run TestRecordScreens
func TestRecordScreens(t *testing.T) {
	to := os.Getenv("ONEKEY_RECORD")
	if to == "" {
		t.Skip("only to make pictures")
	}
	bin := buildBinary(t, "onekey_e2e")
	up, err := mockupstream.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	work := t.TempDir()
	ca, home := filepath.Join(work, "ca.pem"), filepath.Join(work, "user")
	_ = os.WriteFile(ca, up.CAPEM, 0o600)
	for _, d := range []string{".codex", ".claude", ".cursor"} {
		_ = os.MkdirAll(filepath.Join(home, d), 0o700)
	}
	env := []string{"ONEKEY_HOME=" + filepath.Join(work, "home"), "PATH=" + os.Getenv("PATH"), "SystemRoot=" + os.Getenv("SystemRoot"), "LOCALAPPDATA=" + filepath.Join(work, "local"),
		"HOME=" + home, "XDG_CACHE_HOME=" + filepath.Join(work, "cache"), "TERM=xterm-256color", "COLORTERM=truecolor",
		"ONEKEY_E2E_TERMINAL=1", "ONEKEY_E2E_CA_FILE=" + ca, "ONEKEY_E2E_UPSTREAM_ADDR=" + up.Addr(), "ONEKEY_E2E_USERHOME=" + home, "ONEKEY_E2E_BACKUPS=" + work}
	pt, err := ptytest.Start(84, 28, env, bin)
	if err != nil {
		t.Fatal(err)
	}
	defer pt.Close()
	p := &person{pt, t}
	keep := func(name string) {
		time.Sleep(150 * time.Millisecond)
		if err := os.WriteFile(filepath.Join(to, name+".html"), []byte(p.HTML()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	typing := func(name, text string) {
		for i, r := range text {
			p.types(string(r))
			keep(fmt.Sprintf("%s_%02d", name, i+1))
		}
	}
	const pass = "amber canoe whistle forty"
	p.sees("❯ Set up 1Key")
	keep("welcome")
	p.types(keyEnter)
	p.sees("Choose a passphrase")
	p.types(pass)
	p.sees("Strong.")
	keep("setup")
	p.types("\r" + pass + "\r" + keyEnter)
	p.sees("Your backup codes")
	p.types(keyEnter)
	time.Sleep(300 * time.Millisecond)
	if p.Wait(2*time.Second, "Install the command 1key?") == nil {
		p.chooses("Cancel")
	}
	p.sees("❯ Saved keys")
	keep("home_empty")
	add := func(search, secret string, record bool) {
		p.chooses("Add an API key")
		p.sees("Which service")
		if record {
			keep("service")
			typing("service_t", search)
		} else {
			p.types(search)
		}
		p.sees("❯ " + search)
		p.types(keyEnter)
		p.sees("only ever be sent to")
		if record {
			keep("key")
		}
		p.types("\x1b[200~" + secret + "\x1b[201~")
		if record {
			keep("key_filled")
		}
		p.types("\r\r" + keyEnter)
		p.sees(search + " is saved")
	}
	p.types(keyEnter)
	p.sees("Nothing is saved yet")
	add("openai", "sk-example-example-example-1", true)
	keep("saved_one")
	add("github", "ghp_example-example-example", false)
	add("stripe", "sk_test_example-example", false)
	keep("saved")
	p.types(keyEsc)
	p.sees("3 keys saved")
	keep("home")
	p.chooses("Agents")
	p.sees("Claude Code")
	keep("agents")
	p.chooses("Claude Code")
	p.sees("Connect Claude Code?")
	p.chooses("Connect")
	p.sees("Restart Claude Code")
	keep("agents_on")
	p.types(keyEsc)
	p.sees("❯ Agents")

	mcp := exec.Command(bin, "mcp")
	mcp.Env = env
	in, _ := mcp.StdinPipe()
	out, _ := mcp.StdoutPipe()
	if err := mcp.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mcp.Process.Kill(); _ = mcp.Wait() }()
	agent := &mcpClient{t: t, in: in, out: bufio.NewReader(out)}
	agent.rpc("initialize", map[string]any{"clientInfo": map[string]string{"name": "claude-code"}})
	done := make(chan bool, 1)
	go func() {
		_, bad := agent.tool("api_request", map[string]any{"account": "openai", "url": "/v1/models", "reason": "List the models your key can use"})
		done <- bad
	}()
	p.sees("use openai?")
	keep("ask")
	time.Sleep(askPause)
	p.types(keyEnter)
	p.sees("Your passphrase allows openai")
	keep("pass")
	typing("pass_t", pass)
	p.types("\r" + keyEnter)
	p.sees("Allowed. It ends when")
	keep("allowed")
	if <-done {
		t.Fatal("the request did not work")
	}
	p.chooses("Activity")
	p.sees("You allowed ")
	keep("activity")
}
