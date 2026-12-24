package main

// A project that needs an API key, started from the window and by an agent.

import (
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"1api.local/core/internal/browser"
	"1api.local/core/internal/canary"
	"1api.local/core/internal/mockupstream"
)

func TestAppProjects(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the app")
	}
	if browser.Find() == "" || runtime.GOOS != "windows" {
		t.Skip("needs Windows and a Chromium browser")
	}
	bin := buildBinary(t, "onekey_e2e")
	up, err := mockupstream.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	work := t.TempDir()
	home, link, ca, proj, handoff := filepath.Join(work, "home"), filepath.Join(work, "link"), filepath.Join(work, "ca.pem"), filepath.Join(work, "my shop"), filepath.Join(work, "handoff")
	_ = os.WriteFile(ca, up.CAPEM, 0o600)
	_ = os.MkdirAll(home, 0o700)
	_ = os.MkdirAll(proj, 0o700)
	env := append(os.Environ(), "LOCALAPPDATA="+filepath.Join(work, "cache"), "ONEKEY_HOME="+home, "ONEKEY_E2E_HEADLESS=1", "ONEKEY_E2E_LINK_FILE="+link, "ONEKEY_E2E_CA_FILE="+ca, "ONEKEY_E2E_UPSTREAM_ADDR="+up.Addr(), "ONEKEY_EXEC_AGENT="+handoff)
	pass := "amber canoe whistle forty"
	key := canary.NewRegistered("project-key")

	_, ui, appOut, _ := startApp(t, bin, env, link, filepath.Join(work, "ui"))
	ui.js(`await wait(()=>shown("#setup-form"));const f=$("#setup-form");set(f.passphrase,` + jsonText(pass) + `);set(f.again,` + jsonText(pass) + `);f.requestSubmit();await wait(()=>shown("#codes-form"));$("#codes-done").click();await wait(()=>shown("#empty-add"));
		$("[data-page=projects]").click();await wait(()=>shown("#no-projects"));if(shown("#project-first"))throw new Error("offers a project without a key");$("[data-page=saved]").click();await wait(()=>shown("#empty-add"));
		$("#empty-add").click();const a=$("#dlg-add-form"),e=a.elements;set(e.link,"https://platform.openai.com/api-keys");a.requestSubmit();await wait(()=>shown("[data-step='2']"));a.querySelector("[value=api]").click();set(e.secret,` + jsonText("sk-"+key.Value) + `);a.requestSubmit();await wait(()=>$("#items [data-name=openai]"))`)

	// The user adds the project and presses Start. That alone starts nothing.
	helper := `"` + os.Args[0] + `" -test.run=^TestExecAgentHelper$`
	ui.js(`$("[data-page=projects]").click();(await wait(()=>shown("#project-first"))).click();const f=$("#dlg-project-form"),e=f.elements;f.requestSubmit();await wait(()=>$("#dlg-project-form .form-error").textContent);
		set(e.folder,` + jsonText(proj) + `);set(e.command,` + jsonText(helper) + `);if(!$("#project-env").textContent.includes("OPENAI_API_KEY"))throw new Error("does not say where the key is");f.requestSubmit();await wait(()=>$("#projects [data-name='my shop']"));
		(await wait(()=>$("#projects [data-action=start]"))).click()`)
	answer := func() string {
		t.Helper()
		return ui.js(`await wait(()=>$("#dlg-ask").open);const s=$("#dlg-ask").innerText;if(shown("#ask-why")||shown("#ask-more"))throw new Error("shows what is only for agents");await wait(()=>!$("#ask-allow").disabled);const f=$("#dlg-ask-form");set(f.passphrase,` + jsonText(pass) + `);f.requestSubmit();await wait(()=>!$("#dlg-ask").open);return s`)
	}
	started := func() []string {
		t.Helper()
		for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			if b, err := os.ReadFile(handoff); err == nil && strings.Count(string(b), "\n") >= 2 {
				return strings.Split(strings.TrimSpace(string(b)), "\n")
			}
		}
		t.Fatalf("the project did not start: %s", appOut.String())
		return nil
	}
	time.Sleep(500 * time.Millisecond)
	if _, err := os.Stat(handoff); err == nil {
		t.Fatal("started without permission")
	}
	if s := answer(); !strings.Contains(s, "Start my shop with openai?") || !strings.Contains(s, proj) || !strings.Contains(s, "api.openai.com") || !strings.Contains(s, "1Key, with Start") || !strings.Contains(s, "TestExecAgentHelper") {
		t.Fatal(s)
	}
	got := started()
	if mockupstream.ReceivedKey(up.Last().Header) != "sk-"+key.Value {
		t.Fatal("the project's request had no real key")
	}
	if st, body := agentCall(t, map[string]string{"OPENAI_BASE_URL": got[0], "OPENAI_API_KEY": got[1]}, "/chat/completions"); st != http.StatusForbidden || !strings.Contains(body, "wrong_process") {
		t.Fatalf("another program used the project's key: %d %s", st, body)
	}
	ui.js(`await wait(()=>$("#projects .live [data-action=stop]"))`)
	_ = os.WriteFile(handoff+".done", nil, 0o600)
	ui.js(`await wait(()=>$("#projects [data-action=start]"))`)

	// An agent starts the same project in its own shell. The user is asked
	// again, for this program, and once only.
	run := func() (string, error) {
		c := exec.Command(bin, "exec", "--ask", "--key", "openai", "--", os.Args[0], "-test.run=^TestExecAgentHelper$")
		c.Env, c.Dir = env, proj
		out, err := c.CombinedOutput()
		return string(out), err
	}
	type result struct {
		out string
		err error
	}
	done := make(chan result, 1)
	go func() { o, err := run(); done <- result{o, err} }()
	if s := answer(); strings.Contains(s, "with Start") {
		t.Fatal(s)
	}
	if r := <-done; r.err != nil || !strings.Contains(r.out, "AGENT-OK 200") || strings.Contains(r.out, key.Value) {
		t.Fatalf("%v %s", r.err, r.out)
	}
	if out, err := run(); err != nil || !strings.Contains(out, "AGENT-OK 200") {
		t.Fatalf("the second time: %v %s", err, out)
	}

	// A lock ends the permission, and the page forgets the project.
	ui.js(`$("#lock-btn").click();await wait(()=>shown("#open-form"));if(document.body.textContent.includes("my shop"))throw new Error("a locked window still shows the project")`)
	if out, err := run(); err == nil || strings.Contains(out, "AGENT-OK") {
		t.Fatalf("while locked: %s", out)
	}
	outs := []canary.SurfaceOutput{{Surface: "app output", Text: appOut.String()}, {Surface: "handoff", Text: strings.Join(got, "\n")}}
	b, _ := os.ReadFile(filepath.Join(home, "onekey.json"))
	if outs = append(outs, canary.SurfaceOutput{Surface: "settings", Text: string(b)}); !strings.Contains(string(b), "my shop") {
		t.Errorf("the list was not kept: %s", b)
	}
	if leaks := canary.ScanOutputs(outs, key); len(leaks) > 0 {
		t.Fatalf("LEAK: %v", leaks)
	}
}
