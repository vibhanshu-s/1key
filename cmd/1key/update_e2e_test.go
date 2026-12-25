package main

// The life of a downloaded 1Key, with real programs: it updates itself, old
// files open the new version, and agents get along with it being closed.

import (
	"bufio"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"1api.local/core/internal/browser"
	"1api.local/core/internal/mockupstream"
	"1api.local/core/internal/onekey"
)

func TestAppUpdatesItself(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the app")
	}
	if browser.Find() == "" || runtime.GOOS != "windows" {
		t.Skip("needs Windows and a Chromium browser")
	}
	const next = "9.0.0"
	up, err := mockupstream.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	work := t.TempDir()
	// The same program with a later version number.
	control, err := filepath.Abs("../../internal/onekey/control.go")
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile(control)
	if err != nil {
		t.Fatal(err)
	}
	was := `const Version = "` + onekey.Version + `"`
	if strings.Count(string(src), was) != 1 {
		t.Fatal("cannot change the version for this test")
	}
	newer, overlay, newBin := filepath.Join(work, "control.go"), filepath.Join(work, "overlay.json"), filepath.Join(work, "new.exe")
	_ = os.WriteFile(newer, []byte(strings.Replace(string(src), was, `const Version = "`+next+`"`, 1)), 0o600)
	_ = os.WriteFile(overlay, []byte(`{"Replace":{`+jsonText(control)+`:`+jsonText(newer)+`}}`), 0o600)
	built := make(chan error, 1)
	go func() {
		c := exec.Command("go", "build", "-trimpath", "-tags", "onekey_e2e", "-overlay", overlay, "-o", newBin, ".")
		c.Env = append(os.Environ(), "CGO_ENABLED=0")
		out, err := c.CombinedOutput()
		if err != nil {
			err = fmt.Errorf("%w: %s", err, out)
		}
		built <- err
	}()
	bin := buildBinary(t, "onekey_e2e")
	if err := <-built; err != nil {
		t.Fatal(err)
	}
	program, err := os.ReadFile(newBin)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("a newer download while the old one runs", func(t *testing.T) { newerDownload(t, bin, newBin, next) })
	pub, priv, _ := ed25519.GenerateKey(nil)
	sum := sha256.Sum256(program)
	offer, _ := json.Marshal(onekey.Update{Version: next, File: "1key-v" + next + "-windows-amd64.exe", Size: int64(len(program)), SHA256: hex.EncodeToString(sum[:]), Notes: []string{"Quicker sign-ins"}})
	signed, _ := json.Marshal(map[string]string{"update": base64.StdEncoding.EncodeToString(offer), "signature": base64.StdEncoding.EncodeToString(ed25519.Sign(priv, append([]byte("1key-update-v1\n"), offer...)))})
	up.Serve("/downloads/update-windows-amd64.json", signed)
	up.Serve("/downloads/1key-v"+next+"-windows-amd64.exe", program)

	home, link, ca := filepath.Join(work, "home"), filepath.Join(work, "link"), filepath.Join(work, "ca.pem")
	_ = os.WriteFile(ca, up.CAPEM, 0o600)
	_ = os.MkdirAll(home, 0o700)
	_ = os.WriteFile(filepath.Join(home, "onekey.json"), []byte(fmt.Sprintf(`{"proxy_port":%d}`, freePort(t))), 0o600)
	env := append(os.Environ(), "LOCALAPPDATA="+filepath.Join(work, "cache"), "ONEKEY_HOME="+home, "ONEKEY_E2E_HEADLESS=1", "ONEKEY_E2E_LINK_FILE="+link, "ONEKEY_E2E_CA_FILE="+ca, "ONEKEY_E2E_UPSTREAM_ADDR="+up.Addr(),
		"ONEKEY_E2E_UPDATE_KEY="+hex.EncodeToString(pub), "ONEKEY_E2E_MCP_OPENS=1")
	pass := "amber canoe whistle forty"
	kept := filepath.Join(work, "cache", "Programs", "1Key", "1key.exe")
	// Apps that were not started by this test directly are ended through this.
	running := func() int {
		ri, ok := onekey.ReadRunInfo(home)
		if !ok {
			return 0
		}
		return ri.PID
	}
	t.Cleanup(func() {
		if pid := running(); pid != 0 {
			if p, err := os.FindProcess(pid); err == nil {
				_ = p.Kill()
				_, _ = p.Wait()
			}
		}
	})
	ends := func(pid int, what string) {
		t.Helper()
		for dl := time.Now().Add(30 * time.Second); running() == pid; time.Sleep(100 * time.Millisecond) {
			if time.Now().After(dl) {
				t.Fatal(what + ": still running")
			}
		}
	}
	enter := `await wait(()=>shown("#open-form"));{const o=$("#open-form");set(o.elements.passphrase,` + jsonText(pass) + `);o.requestSubmit()}await wait(()=>shown("#app"));`

	_, ui, appOut, exited := startApp(t, bin, env, link, filepath.Join(work, "ui1"))
	ui.js(`await wait(()=>shown("#setup-form"));const f=$("#setup-form");set(f.passphrase,` + jsonText(pass) + `);set(f.again,` + jsonText(pass) + `);f.requestSubmit();await wait(()=>shown("#codes-form"));$("#codes-done").click();await wait(()=>shown("#empty-add"));if(shown("#update-ready")||shown("#update-ask"))throw new Error("bothers a new user with updates")`)
	// An agent works with the copy the whole time.
	c := exec.Command(kept, "mcp")
	c.Env = env
	in, _ := c.StdinPipe()
	out, _ := c.StdoutPipe()
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Process.Kill(); _ = c.Wait() }()
	agent := &mcpClient{t: t, in: in, out: bufio.NewReader(out)}
	agent.rpc("initialize", map[string]any{"protocolVersion": "2025-06-18", "clientInfo": map[string]string{"name": "test-agent"}})
	if txt, bad := agent.tool("list_accounts", nil); bad {
		t.Fatal(txt)
	}
	if up.Count() != 0 {
		t.Fatalf("contacted somebody without being asked to: %v", up.Since(0))
	}
	ui.js(`$("[data-page=settings]").click();await wait(()=>shown("#updates"));if(!$("#update-text").textContent.includes("only when you press"))throw new Error($("#update-text").textContent);$("#update-check").click();await wait(()=>shown("#update-ready"));if(!$("#update-ready").textContent.includes("` + next + `"))throw new Error($("#update-ready").textContent);
		$("#update-btn").click();await wait(()=>$("#dlg-sure").open);const s=$("#dlg-sure").innerText;if(!s.includes("Quicker sign-ins")||!s.includes("passphrase"))throw new Error(s);if(document.documentElement.scrollWidth>innerWidth)throw new Error("too wide");$("#dlg-sure-form").requestSubmit();await new Promise(r=>setTimeout(r,50))`)
	select {
	case err := <-exited:
		if err != nil {
			t.Fatalf("%v %s", err, appOut.String())
		}
	case <-time.After(60 * time.Second):
		t.Fatalf("the old version did not end: %s", appOut.String())
	}
	ui = openUI(t, link, filepath.Join(work, "ui2"), appOut)
	ui.js(enter + `$("[data-page=settings]").click();await wait(()=>$("#about").textContent.includes("` + next + `"));if(shown("#update-ready"))throw new Error("offers itself");$("#update-check").click();await wait(()=>$("#toast").textContent.includes("newest"))`)
	if have, _ := os.ReadFile(kept); string(have) != string(program) {
		t.Fatal("agents still start the old version")
	}
	if txt, bad := agent.tool("list_accounts", nil); bad {
		t.Fatalf("the agent was cut off by the update: %s", txt)
	}

	// The user quits. The agent leaves it at that.
	pid := running()
	ui.js(`$("#quit-btn").click();$("#dlg-sure-form").requestSubmit();await new Promise(r=>setTimeout(r,50))`)
	ends(pid, "quit")
	if txt, bad := agent.tool("list_accounts", nil); !bad || !strings.Contains(txt, "the user quit 1Key") {
		t.Fatal(txt)
	}
	time.Sleep(time.Second)
	if running() != 0 {
		t.Fatal("an agent opened what the user had quit")
	}

	// The old download, wherever it is now: opens the new version.
	moved := filepath.Join(work, "elsewhere", "1key (1).exe")
	_ = os.MkdirAll(filepath.Dir(moved), 0o700)
	if err := os.Rename(bin, moved); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(link)
	first := exec.Command(moved)
	first.Env = env
	if o, err := first.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, o)
	}
	ui = openUI(t, link, filepath.Join(work, "ui3"), appOut)
	ui.js(enter + `$("[data-page=settings]").click();await wait(()=>$("#about").textContent.includes("` + next + `"));const s=$("#lock-after");await wait(()=>s.value==="0");s.value="-1";s.dispatchEvent(new Event("change"));await wait(()=>$("#toast").textContent==="Saved.")`)
	if have, _ := os.ReadFile(kept); string(have) != string(program) {
		t.Fatal("the old download took the place of the new version")
	}

	// Closed, but not quit, and every download is gone: an agent opens it.
	pid = running()
	if err := closeAppWindow(pid); err != nil {
		t.Fatal(err)
	}
	ends(pid, "closed")
	if err := os.Remove(moved); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(link)
	if txt, bad := agent.tool("list_accounts", nil); !bad || !strings.Contains(txt, "its window was opened") {
		t.Fatal(txt)
	}
	ui = openUI(t, link, filepath.Join(work, "ui4"), appOut)
	if txt, bad := agent.tool("list_accounts", nil); !bad {
		t.Fatalf("the agent got in without the passphrase: %s", txt)
	}
	ui.js(enter)
	if txt, bad := agent.tool("list_accounts", nil); bad {
		t.Fatalf("the agent cannot go on: %s", txt)
	}
	// It lives on without the agent.
	_ = c.Process.Kill()
	_ = c.Wait()
	time.Sleep(time.Second)
	ui.js(`await wait(()=>shown("#app"));$("[data-page=settings]").click();await wait(()=>shown("#quit-btn"));$("#quit-btn").click();$("#dlg-sure-form").requestSubmit();await new Promise(r=>setTimeout(r,50))`)
	ends(running(), "quit at the end")
	for _, r := range up.Since(0) {
		if !strings.HasPrefix(r, "GET "+onekey.UpdateHost+"/downloads/") {
			t.Errorf("unexpected: %s", r)
		}
	}
}

// newerDownload opens a newer file while an older 1Key runs without a window.
func newerDownload(t *testing.T, bin, newBin, next string) {
	work := t.TempDir()
	home, link := filepath.Join(work, "home"), filepath.Join(work, "link")
	_ = os.MkdirAll(home, 0o700)
	_ = os.WriteFile(filepath.Join(home, "onekey.json"), []byte(fmt.Sprintf(`{"proxy_port":%d}`, freePort(t))), 0o600)
	env := append(os.Environ(), "LOCALAPPDATA="+filepath.Join(work, "cache"), "ONEKEY_HOME="+home, "ONEKEY_E2E_HEADLESS=1", "ONEKEY_E2E_LINK_FILE="+link)
	pass := "amber canoe whistle forty"
	old, ui, _, exited := startApp(t, bin, env, link, filepath.Join(work, "ui1"))
	ui.js(`await wait(()=>shown("#setup-form"));const f=$("#setup-form");set(f.passphrase,` + jsonText(pass) + `);set(f.again,` + jsonText(pass) + `);f.requestSubmit();await wait(()=>shown("#codes-form"));$("#codes-done").click();await wait(()=>shown("#empty-add"));
		$("#empty-add").click();const g=$("#dlg-add-form"),e=g.elements;set(e.link,"https://platform.openai.com/api-keys");g.requestSubmit();await wait(()=>shown("[data-step='2']"));g.querySelector("[value=api]").click();set(e.secret,"sk-testtesttesttest0099");g.requestSubmit();await wait(()=>$("#items [data-name=openai]"))`)
	if err := closeAppWindow(old.Process.Pid); err != nil {
		t.Fatal(err)
	}
	// The user says no: the old one goes on.
	no := exec.Command(newBin)
	no.Env = env
	if out, err := no.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	select {
	case <-exited:
		t.Fatal("ended without the user's yes")
	case <-time.After(time.Second):
	}
	_ = os.Remove(link)
	_, ui, _, newExited := startApp(t, newBin, append(env, "ONEKEY_E2E_AGREE=1"), link, filepath.Join(work, "ui2"))
	select {
	case <-exited:
	case <-time.After(10 * time.Second):
		t.Fatal("the old one still runs")
	}
	ui.js(`await wait(()=>shown("#open-form"));const o=$("#open-form");set(o.elements.passphrase,` + jsonText(pass) + `);o.requestSubmit();await wait(()=>shown("#app")&&$("#items [data-name=openai]"));$("[data-page=settings]").click();await wait(()=>$("#about").textContent.includes("` + next + `"));$("#quit-btn").click();$("#dlg-sure-form").requestSubmit();await new Promise(r=>setTimeout(r,50))`)
	select {
	case <-newExited:
	case <-time.After(30 * time.Second):
		t.Fatal("did not quit")
	}
	want, _ := os.ReadFile(newBin)
	if have, _ := os.ReadFile(filepath.Join(work, "cache", "Programs", "1Key", "1key.exe")); string(have) != string(want) {
		t.Error("agents still start the old one")
	}
}
