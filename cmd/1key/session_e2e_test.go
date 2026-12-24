package main

// One answer for a whole session, through the real window: an agent works with
// several accounts and a project without a second question.

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"1api.local/core/internal/browser"
	"1api.local/core/internal/canary"
	"1api.local/core/internal/mockupstream"
)

func TestAppSession(t *testing.T) {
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
	_ = os.WriteFile(filepath.Join(home, "onekey.json"), []byte(fmt.Sprintf(`{"proxy_port":%d}`, freePort(t))), 0o600)
	env := append(os.Environ(), "LOCALAPPDATA="+filepath.Join(work, "cache"), "ONEKEY_HOME="+home, "ONEKEY_E2E_HEADLESS=1", "ONEKEY_E2E_LINK_FILE="+link, "ONEKEY_E2E_CA_FILE="+ca, "ONEKEY_E2E_UPSTREAM_ADDR="+up.Addr(), "ONEKEY_EXEC_AGENT="+handoff)
	pass := "amber canoe whistle forty"
	pw, key, mail, next := canary.NewRegistered("session-password"), canary.NewRegistered("session-key"), canary.NewRegistered("session-mail"), canary.NewRegistered("session-next")

	_, ui, appOut, _ := startApp(t, bin, env, link, filepath.Join(work, "ui"))
	ui.js(`await wait(()=>shown("#setup-form"));const f=$("#setup-form");set(f.passphrase,` + jsonText(pass) + `);set(f.again,` + jsonText(pass) + `);f.requestSubmit();await wait(()=>shown("#codes-form"));$("#codes-done").click();await wait(()=>shown("#empty-add"))`)
	add := func(link, kind, fields string) {
		t.Helper()
		ui.js(`(shown("#add-btn")||$("#empty-add")).click();const f=$("#dlg-add-form"),e=f.elements;set(e.link,` + jsonText(link) + `);f.requestSubmit();await wait(()=>shown("[data-step='2']"));f.querySelector("[value=` + kind + `]").click();` + fields +
			`const n=e.name.value;f.requestSubmit();await wait(()=>$("#items [data-name='"+n+"']")||f.querySelector(".form-error").textContent);if(f.querySelector(".form-error").textContent)throw new Error(f.querySelector(".form-error").textContent)`)
	}
	add("https://api.example.test/login", "login", `set(e.name,"shop");set(e.email,"owner@example.test");set(e.password,`+jsonText(pw.Value)+`);`)
	// A known site: no box for a username that nobody has.
	add("https://platform.openai.com/api-keys", "api", `if(shown("#dlg-add .userkey"))throw new Error("asks for a username that is not needed");set(e.secret,`+jsonText("sk-"+key.Value)+`);`)
	// An unknown one: the box is there, and filling it in chooses the method.
	add("https://api.example.test/keys", "api", `set(e.name,"mail");if(!shown("#dlg-add .userkey")||!shown("#userkey-hint"))throw new Error("no box for a username");
		set(e.keyuser,"alice");if(e.auth.value!=="basic")throw new Error("would not send the username");set(e.keyuser,"");if(e.auth.value!=="bearer")throw new Error("still waits for a username");set(e.keyuser,"alice");set(e.secret,`+jsonText(mail.Value)+`);`)
	// A site that is known for it says what to enter.
	ui.js(`$("#add-btn").click();const f=$("#dlg-add-form"),e=f.elements;set(e.link,"https://console.twilio.com/");f.requestSubmit();await wait(()=>shown("[data-step='2']"));f.querySelector("[value=api]").click();
		if($("#userkey-name").textContent!=="Account SID"||e.host.value!=="api.twilio.com")throw new Error($("#userkey-name").textContent+" "+e.host.value);set(e.secret,"0123456789abcdef");f.requestSubmit();await wait(()=>f.querySelector(".form-error").textContent.includes("username"));$("#dlg-add [data-cancel]").click()`)

	c := exec.Command(bin, "mcp")
	c.Env = env
	in, _ := c.StdinPipe()
	out, _ := c.StdoutPipe()
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Process.Kill() }()
	agent := &mcpClient{t: t, in: in, out: bufio.NewReader(out)}
	agent.rpc("initialize", map[string]any{"clientInfo": map[string]string{"name": "night-worker"}})

	// The one question. What it covers is spelled out before the passphrase.
	asked := make(chan string, 1)
	go func() {
		asked <- ui.js(`await wait(()=>$("#dlg-ask").open);const f=$("#dlg-ask-form");if($("#ask-all").checked||!shown("#ask-all-row"))throw new Error("must be offered, and off");await wait(()=>!$("#ask-allow").disabled);
			$("#ask-all").click();if(!$("#ask-allow").disabled)throw new Error("no time to read what changed");if(shown("#ask-more"))throw new Error("two lists at once");const s=$("#dlg-ask").innerText;
			await wait(()=>!$("#ask-allow").disabled);set(f.passphrase,` + jsonText(pass) + `);f.requestSubmit();await wait(()=>!$("#dlg-ask").open);return s`)
	}()
	if txt, bad := agent.tool("api_request", map[string]any{"account": "openai", "reason": "Sort the orders", "url": "/v1/models"}); bad {
		t.Fatal(txt)
	}
	s := <-asked
	for _, w := range []string{"night-worker", "Sort the orders", "will also allow: mail, shop", "start your projects", "Allow all 3", "This session ends"} {
		if !strings.Contains(s, w) {
			t.Errorf("the question does not say %q: %s", w, s)
		}
	}
	// From here on any question is a failure.
	quiet := func(what string) {
		t.Helper()
		if ui.js(`await new Promise(r=>setTimeout(r,1800));return $("#dlg-ask").open?$("#dlg-ask").innerText:""`) != "" {
			t.Fatalf("asked again: %s", what)
		}
	}
	if txt, bad := agent.tool("api_request", map[string]any{"account": "mail", "url": "/v1/send", "method": "POST", "body": "x"}); bad || !strings.Contains(txt, `"status":200`) {
		t.Fatal(txt)
	}
	if got := up.Last().Header.Get("Authorization"); got != "Basic "+base64.StdEncoding.EncodeToString([]byte("alice:"+mail.Value)) {
		t.Fatal("the username did not go with the key")
	}
	if txt, bad := agent.tool("sign_in", map[string]any{"account": "shop"}); bad || !strings.Contains(txt, "# Signed in") {
		t.Fatal(txt)
	}
	command := `"` + os.Args[0] + `" -test.run=^TestExecAgentHelper$`
	txt, bad := agent.tool("project_command", map[string]any{"accounts": []string{"openai"}, "folder": proj, "command": command, "reason": "Try the shop"})
	if bad || !strings.Contains(txt, "exec --ask --key openai -- ") || !strings.Contains(txt, proj) {
		t.Fatal(txt)
	}
	_ = os.WriteFile(handoff+".done", nil, 0o600)
	run := func(args ...string) (string, error) {
		x := exec.Command(bin, append([]string{"exec", "--ask", "--key", "openai", "--", os.Args[0]}, args...)...)
		x.Env, x.Dir = env, proj
		b, err := x.CombinedOutput()
		return string(b), err
	}
	if o, err := run("-test.run=^TestExecAgentHelper$"); err != nil || !strings.Contains(o, "AGENT-OK 200") {
		t.Fatalf("%v %s", err, o)
	}
	quiet("in the session")

	// A project the agent did not name is still asked about.
	refused := make(chan string, 1)
	go func() {
		refused <- ui.js(`await wait(()=>$("#dlg-ask").open);const s=$("#ask-title").textContent;if(shown("#ask-all-row"))throw new Error("a project offers the session");await wait(()=>!$("#ask-deny").disabled);$("#ask-deny").click();await wait(()=>!$("#dlg-ask").open);return s`)
	}()
	if o, err := run("-test.run=^TestExecAgentHelper$", "-test.v"); err == nil || strings.Contains(o, "AGENT-OK") {
		t.Fatalf("another command: %s", o)
	}
	<-refused

	// The window shows the session, and the new key keeps its username.
	ui.js(`$("[data-page=agents]").click();await wait(()=>$("#agents").textContent.includes("Allowed for this session"));$("[data-page=saved]").click();
		[...document.querySelectorAll("#items [data-name=mail] button")].find(b=>b.textContent==="Change").click();if(!shown("#dlg-edit .userkey"))throw new Error("no username to change");
		const f=$("#dlg-edit-form");set(f.elements.secret,` + jsonText(next.Value) + `);f.requestSubmit();await wait(()=>!$("#dlg-edit").open||f.querySelector(".form-error").textContent);if($("#dlg-edit").open)throw new Error(f.querySelector(".form-error").textContent)`)
	if txt, bad := agent.tool("api_request", map[string]any{"account": "mail", "url": "/v1/send"}); bad {
		t.Fatal(txt)
	}
	if got := up.Last().Header.Get("Authorization"); got != "Basic "+base64.StdEncoding.EncodeToString([]byte("alice:"+next.Value)) {
		t.Fatal("the new key lost its username")
	}

	// Disconnect ends all of it.
	ui.js(`$("[data-page=agents]").click();(await wait(()=>$("#agents [data-action=end]"))).click();await wait(()=>!$("#agents [data-action=end]"));$("#agents").scrollIntoView()`)
	again := make(chan string, 1)
	go func() {
		again <- ui.js(`await wait(()=>$("#dlg-ask").open);if($("#ask-all").checked)throw new Error("the tick stayed");await wait(()=>!$("#ask-deny").disabled);$("#ask-deny").click();await wait(()=>!$("#dlg-ask").open);return ""`)
	}()
	if txt, bad := agent.tool("api_request", map[string]any{"account": "mail", "url": "/v1/send"}); !bad || !strings.Contains(txt, "did not allow") {
		t.Fatalf("after Disconnect: %s", txt)
	}
	<-again

	outs := []canary.SurfaceOutput{{Surface: "agent", Text: agent.log.String()}, {Surface: "app output", Text: appOut.String()}}
	if strings.Contains(agent.log.String(), "alice") {
		t.Error("the agent received the username of a key")
	}
	_ = filepath.Walk(home, func(p string, i os.FileInfo, err error) error {
		if err == nil && !i.IsDir() {
			b, _ := os.ReadFile(p)
			outs = append(outs, canary.SurfaceOutput{Surface: p, Text: string(b)})
		}
		return nil
	})
	if leaks := canary.ScanOutputs(outs, pw, key, mail, next); len(leaks) > 0 {
		t.Fatalf("LEAK: %v", leaks)
	}
}
