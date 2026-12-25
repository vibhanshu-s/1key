package main

// The menu of 1Key for Linux as a person uses it: the real binary in a real
// pseudo terminal, with keys pressed and the screen read. It runs on Windows
// too: the test build can switch the window off.

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"1api.local/core/internal/canary"
	"1api.local/core/internal/mockupstream"
	"1api.local/core/internal/ptytest"
)

const (
	keyDown  = "\x1b[B"
	keyEnter = "\r"
	keyEsc   = "\x1b"
)

type person struct {
	*ptytest.Program
	t *testing.T
}

func (p *person) sees(want ...string) {
	p.t.Helper()
	if err := p.Wait(30*time.Second, want...); err != nil {
		p.t.Fatal(err)
	}
	if dir := os.Getenv("ONEKEY_SCREENS"); dir != "" { // pictures for people
		n, _ := filepath.Glob(filepath.Join(dir, "*.html"))
		_ = os.WriteFile(filepath.Join(dir, fmt.Sprintf("%02d.html", len(n)+1)), []byte(p.HTML()), 0o600)
	}
}

func (p *person) types(s string) {
	p.t.Helper()
	if _, err := p.Keys.Write([]byte(s)); err != nil {
		p.t.Fatal(err)
	}
}

// chooses moves to the row that starts with label, and presses Enter.
func (p *person) chooses(label string) {
	p.t.Helper()
	for range 60 {
		if strings.Contains(p.Text(), "❯ "+label) {
			p.types(keyEnter)
			return
		}
		was := p.Text()
		p.types(keyDown)
		for i := 0; i < 40 && p.Text() == was; i++ {
			time.Sleep(25 * time.Millisecond)
		}
	}
	p.t.Fatalf("no way to choose %q:\n%s", label, p.Text())
}

func TestMenuInTerminal(t *testing.T) {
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
	ca, home := filepath.Join(work, "ca.pem"), filepath.Join(work, "user")
	_ = os.WriteFile(ca, up.CAPEM, 0o600)
	_ = os.MkdirAll(filepath.Join(home, ".codex"), 0o700)
	_ = os.MkdirAll(filepath.Join(work, "backups"), 0o700)
	env := []string{"ONEKEY_HOME=" + filepath.Join(work, "home"), "PATH=" + os.Getenv("PATH"), "SystemRoot=" + os.Getenv("SystemRoot"), "LOCALAPPDATA=" + filepath.Join(work, "local"),
		"HOME=" + home, "XDG_CACHE_HOME=" + filepath.Join(work, "cache"), "TERM=xterm-256color", "COLORTERM=truecolor",
		"ONEKEY_E2E_TERMINAL=1", "ONEKEY_E2E_CA_FILE=" + ca, "ONEKEY_E2E_UPSTREAM_ADDR=" + up.Addr(), "ONEKEY_E2E_USERHOME=" + home, "ONEKEY_E2E_BACKUPS=" + filepath.Join(work, "backups")}
	start := func() *person {
		t.Helper()
		p, err := ptytest.Start(100, 34, env, bin)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)
		return &person{p, t}
	}
	key, pass := canary.NewRegistered("menu-key"), "amber canoe whistle forty"
	var typed []string // must never be on the screen

	// Setting up.
	p := start()
	p.sees("Welcome", "❯ Set up 1Key")
	p.types(keyEnter)
	p.sees("Choose a passphrase")
	p.types("short\r" + "short\r" + keyEnter)
	p.sees("choose a longer passphrase")
	p.types(pass + "\r" + "something else 9\r" + keyEnter)
	p.sees("passphrases are different")
	p.types(pass)
	p.sees("Strong.")
	p.types("\r" + pass + "\r" + keyEnter)
	p.sees("Your backup codes", "❯ I have written them down")
	code := regexp.MustCompile(`(?m)^    (\S+-\S+)$`).FindStringSubmatch(p.Text())
	if code == nil {
		t.Fatalf("no codes: %s", p.Text())
	}
	typed = append(typed, pass)
	p.types(keyEnter)
	time.Sleep(300 * time.Millisecond)
	if p.Wait(3*time.Second, "Install the command 1key?") == nil {
		p.chooses("Cancel")
	}
	p.sees("❯ Saved keys", "Quit")
	if strings.Contains(p.Text(), code[1]) {
		t.Fatal("a backup code stayed on the screen")
	}

	// Saving a key, found by typing.
	p.types(keyEnter)
	p.sees("Nothing is saved yet", "❯ Add an API key")
	p.types(keyEnter)
	p.sees("Which service")
	p.types("opena")
	p.sees("❯ openai")
	p.types(keyEnter)
	p.sees("only ever be sent to api.openai.com")
	p.types("\x1b[200~sk-" + key.Value + "\n\x1b[201~") // pasted, with a line break
	p.types("\r" + "\r")
	p.types(keyEnter)
	p.sees("openai is saved", "api.openai.com")
	typed = append(typed, key.Value)
	p.types(keyEsc)
	p.sees("1 key saved")

	// Another 1Key while this one is open.
	other := exec.Command(bin)
	other.Env = env
	if out, err := other.CombinedOutput(); err == nil || !strings.Contains(string(out), "needs a terminal") {
		t.Fatalf("without a terminal: %s", out)
	}

	// An agent asks. The question comes by itself; its words cannot change the screen.
	mcp := exec.Command(bin, "mcp")
	mcp.Env = env
	in, _ := mcp.StdinPipe()
	out, _ := mcp.StdoutPipe()
	if err := mcp.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mcp.Process.Kill(); _ = mcp.Wait() }()
	agent := &mcpClient{t: t, in: in, out: bufio.NewReader(out)}
	agent.rpc("initialize", map[string]any{"clientInfo": map[string]string{"name": "test-agent"}})
	type answer struct {
		txt string
		bad bool
	}
	ask := func(account string) chan answer {
		c := make(chan answer, 1)
		go func() {
			txt, bad := agent.tool("api_request", map[string]any{"account": account, "url": "/v1/echo-key", "reason": "Check the weather\x1b[2J\x1b]52;c;aGk=\x07"})
			c <- answer{txt, bad}
		}()
		return c
	}
	c := ask("openai")
	p.sees("Let test-agent use openai?", "api.openai.com", "GET /v1/echo-key", "Check the weather", "❯ Allow for this session")
	if strings.Contains(p.Raw(), "\x1b]52;") || p.Bells == 0 {
		t.Fatal("the agent's words reached the terminal, or it was not told")
	}
	time.Sleep(askPause)
	p.types(keyEnter)
	p.sees("Your passphrase allows openai")
	p.types("not my passphrase\r" + keyEnter)
	p.sees("wrong passphrase")
	if up.Count() != 0 {
		t.Fatal("used before it was allowed")
	}
	time.Sleep(time.Second) // the wait after a wrong one
	p.types(pass + "\r" + keyEnter)
	p.sees("Allowed. It ends when")
	if a := <-c; a.bad || !strings.Contains(a.txt, `"status":200`) {
		t.Fatal(a.txt)
	}
	if got := mockupstream.ReceivedKey(up.Last().Header); got != "sk-"+key.Value {
		t.Fatal("the provider did not get the key")
	}

	// Agents: what is connected, and connecting one.
	p.chooses("Agents")
	p.sees("Using 1Key now", "test-agent", "allowed: openai", "Codex")
	p.chooses("Codex")
	p.sees("Connect Codex?", "❯ Cancel")
	if !strings.Contains(strings.Join(strings.Fields(p.Text()), ""), "config.toml") { // a long path wraps
		t.Fatal("it does not say which file changes:\n" + p.Text())
	}
	p.chooses("Connect")
	p.sees("Restart Codex", "set up")
	if b, _ := os.ReadFile(filepath.Join(home, ".codex", "config.toml")); !strings.Contains(string(b), "mcp_servers.1key") {
		t.Fatalf("not connected: %s", b)
	}
	p.chooses("test-agent")
	p.sees("Started by", "used 1 time")
	p.chooses("Disconnect")
	p.sees("test-agent is disconnected")
	p.types(keyEsc)

	// Activity and settings.
	p.sees("❯ Agents")
	p.chooses("Activity")
	p.sees("api.openai.com (1 time)", "You allowed test-agent to use openai")
	p.types(keyEsc)
	p.sees("❯ Activity")
	p.chooses("Settings")
	p.sees("no backup yet")
	p.chooses("Back up")
	p.sees("one encrypted file")
	p.types(pass + "\r" + keyEnter)
	p.sees("Backed up to")
	p.chooses("Check the activity log")
	p.sees("The log is intact")
	p.chooses("New backup codes")
	p.types(pass + "\r" + keyEnter)
	p.sees("Your backup codes")
	code = regexp.MustCompile(`(?m)^    (\S+-\S+)$`).FindStringSubmatch(p.Text())
	p.types(keyEnter)
	p.sees("❯ New backup codes")
	p.types(keyEsc)
	p.sees("❯ Settings")

	// Locking and opening again, also with a code.
	p.chooses("Lock")
	p.sees("Enter your passphrase")
	if strings.Contains(p.Text(), "openai") {
		t.Fatal("a locked 1Key names what is saved")
	}
	p.types("wrong one here\r" + keyEnter)
	p.sees("wrong passphrase")
	time.Sleep(time.Second) // the wait after a wrong one
	p.chooses("Use a backup code")
	next := "violet tractor lemon orbit"
	p.sees("Open with a backup code")
	p.types(code[1] + "\r" + next + "\r" + next + "\r" + keyEnter)
	p.sees("Your backup codes")
	typed = append(typed, next)
	p.types(keyEnter)
	time.Sleep(300 * time.Millisecond)
	if p.Wait(3*time.Second, "Install the command 1key?") == nil {
		p.chooses("Cancel")
	}
	p.sees("1 key saved", "❯ Saved keys")

	// Leaving gives the terminal back.
	p.types("\x03")
	p.sees("Quit 1Key?")
	p.chooses("Quit")
	select {
	case err := <-p.Done():
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("it does not end:\n%s", p.Text())
	}
	for _, s := range typed {
		if strings.Contains(p.Raw(), s) {
			t.Fatal("something secret was shown")
		}
	}

	// Restoring the backup into a new 1Key.
	env[0] = "ONEKEY_HOME=" + filepath.Join(work, "second")
	p = start()
	p.sees("Welcome")
	p.chooses("I have a backup")
	p.sees(".1keybackup")
	p.types(keyEnter)
	p.sees("Passphrase of that backup")
	p.types(pass + "\r" + keyEnter)
	p.sees("Your backup is restored", "1 key saved")
	p.types("\x03")
	p.sees("Quit 1Key?")
	p.types("\x03")
	select {
	case <-p.Done():
	case <-time.After(20 * time.Second):
		t.Fatal("it does not end")
	}
}
