package main

// The real app, window, MCP server and sign-in browser together, against a
// local mock website and API. Everything the agent receives, and every file
// 1Key leaves behind, is searched for the saved secrets.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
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
	"1api.local/core/internal/onekey"
)

type uiDriver struct {
	t    *testing.T
	b    *browser.Browser
	sess string
}

func (u *uiDriver) js(code string) string {
	u.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var r struct {
		Result struct {
			Value any `json:"value"`
		} `json:"result"`
		Exception json.RawMessage `json:"exceptionDetails"`
	}
	src := `(async()=>{const $=q=>document.querySelector(q),wait=async f=>{for(let i=0;i<150;i++){const v=f();if(v)return v;await new Promise(r=>setTimeout(r,100))}throw new Error("timed out: "+f+" on screen: "+document.body.innerText.slice(0,300))};
	const shown=q=>{const e=$(q);return e&&!e.closest(".hidden")&&e};const set=(e,v)=>{e.value=v;e.dispatchEvent(new Event("input",{bubbles:true}))};` + code + `})()`
	if err := u.b.Call(ctx, u.sess, "Runtime.evaluate", map[string]any{"expression": src, "awaitPromise": true, "returnByValue": true}, &r); err != nil {
		u.t.Fatal(err)
	}
	if r.Exception != nil {
		u.t.Fatalf("window: %s\n%s", r.Exception, code)
	}
	return fmt.Sprint(r.Result.Value)
}

// size sets the size of the page (0, 0: as before).
func (u *uiDriver) size(w, h int) {
	u.t.Helper()
	method, params := "Emulation.setDeviceMetricsOverride", map[string]any{"width": w, "height": h, "deviceScaleFactor": 1, "mobile": false}
	if w == 0 {
		method, params = "Emulation.clearDeviceMetricsOverride", nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := u.b.Call(ctx, u.sess, method, params, nil); err != nil {
		u.t.Fatal(err)
	}
}

type mcpClient struct {
	t   *testing.T
	in  io.WriteCloser
	out *bufio.Reader
	n   int
	log strings.Builder
}

func (m *mcpClient) rpc(method string, params any) map[string]any {
	m.t.Helper()
	m.n++
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": m.n, "method": method, "params": params})
	if _, err := m.in.Write(append(b, '\n')); err != nil {
		m.t.Fatal(err)
	}
	line, err := m.out.ReadString('\n')
	if err != nil {
		m.t.Fatalf("%s: %v", method, err)
	}
	m.log.WriteString(line)
	var r map[string]any
	if err := json.Unmarshal([]byte(line), &r); err != nil {
		m.t.Fatalf("not JSON on stdout: %q", line)
	}
	return r
}

func (m *mcpClient) tool(name string, args map[string]any) (string, bool) {
	m.t.Helper()
	r := m.rpc("tools/call", map[string]any{"name": name, "arguments": args})["result"].(map[string]any)
	return r["content"].([]any)[0].(map[string]any)["text"].(string), r["isError"].(bool)
}

// startApp starts the app and opens a second page of its window for the test.
func startApp(t *testing.T, bin string, env []string, link, profile string) (*exec.Cmd, *uiDriver, *syncBuffer, chan error) {
	t.Helper()
	app := exec.Command(bin)
	app.Env = env
	appOut := &syncBuffer{}
	app.Stdout, app.Stderr = appOut, appOut
	if err := app.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- app.Wait() }()
	t.Cleanup(func() { _ = app.Process.Kill() })
	return app, openUI(t, link, profile, appOut), appOut, exited
}

// openUI waits for the window's link and opens a page for the test with it.
func openUI(t *testing.T, link, profile string, appOut *syncBuffer) *uiDriver {
	t.Helper()
	var addr string
	for dl := time.Now().Add(40 * time.Second); addr == ""; time.Sleep(100 * time.Millisecond) {
		if b, err := os.ReadFile(link); err == nil {
			addr = string(b)
			_ = os.Remove(link) // each works once
		}
		if time.Now().After(dl) {
			t.Fatalf("no window: %s", appOut.String())
		}
	}
	ub, err := browser.Launch(browser.Options{ProfileDir: profile, Headless: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeBrowser(t, ub) })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var tg struct {
		ID string `json:"targetId"`
	}
	var ss struct {
		ID string `json:"sessionId"`
	}
	if err := ub.Call(ctx, "", "Target.createTarget", map[string]any{"url": addr}, &tg); err != nil {
		t.Fatal(err)
	}
	if err := ub.Call(ctx, "", "Target.attachToTarget", map[string]any{"targetId": tg.ID, "flatten": true}, &ss); err != nil {
		t.Fatal(err)
	}
	ui := &uiDriver{t, ub, ss.ID}
	for i := 0; ; i++ { // until the redirect to the page is done
		var r struct {
			Result struct {
				Value bool `json:"value"`
			} `json:"result"`
		}
		if ub.Call(ctx, ss.ID, "Runtime.evaluate", map[string]any{"expression": `document.readyState==="complete"&&!!document.querySelector("#gate")`, "returnByValue": true}, &r) == nil && r.Result.Value {
			break
		}
		if i > 100 {
			t.Fatal("the page did not load")
		}
		time.Sleep(100 * time.Millisecond)
	}
	return ui
}

func TestAppWithAgent(t *testing.T) {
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
	home, link, ca := filepath.Join(work, "home"), filepath.Join(work, "link"), filepath.Join(work, "ca.pem")
	_ = os.WriteFile(ca, up.CAPEM, 0o600)
	_ = os.MkdirAll(home, 0o700)
	_ = os.WriteFile(filepath.Join(home, "onekey.json"), []byte(fmt.Sprintf(`{"proxy_port":%d}`, freePort(t))), 0o600)
	env := append(os.Environ(), "LOCALAPPDATA="+filepath.Join(work, "cache"), "ONEKEY_HOME="+home, "ONEKEY_E2E_HEADLESS=1", "ONEKEY_E2E_CLIPBOARD="+filepath.Join(work, "clipboard"), "ONEKEY_E2E_LINK_FILE="+link, "ONEKEY_E2E_CA_FILE="+ca, "ONEKEY_E2E_UPSTREAM_ADDR="+up.Addr())
	pass := "amber canoe whistle forty"
	pw, key := canary.NewRegistered("app-password"), canary.NewRegistered("app-key")
	user := "owner.of.shop@example.test"

	startMCP := func() (*mcpClient, *exec.Cmd) {
		c := exec.Command(bin, "mcp")
		c.Env = env
		in, _ := c.StdinPipe()
		out, _ := c.StdoutPipe()
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		return &mcpClient{t: t, in: in, out: bufio.NewReader(out)}, c
	}
	agent, agentCmd := startMCP()
	defer func() { _ = agentCmd.Process.Kill() }()
	r := agent.rpc("initialize", map[string]any{"protocolVersion": "2025-06-18", "clientInfo": map[string]string{"name": "test-agent"}})
	if about := r["result"].(map[string]any)["instructions"].(string); !strings.Contains(about, "project_command") || !strings.Contains(about, "env_base") {
		t.Fatalf("does not say how to start a project: %s", about)
	}
	if r["result"].(map[string]any)["protocolVersion"] != "2025-06-18" {
		t.Fatal(r)
	}
	// An agent that starts before 1Key gets an answer it can act on.
	if txt, bad := agent.tool("list_accounts", nil); !bad || !strings.Contains(txt, "open the 1Key app") {
		t.Fatalf("app closed: %s", txt)
	}

	app, ui, appOut, exited := startApp(t, bin, env, link, filepath.Join(work, "ui"))

	// First use: choose a passphrase, then save a login and an API key.
	began := time.Now()
	ui.js(`await wait(()=>shown("#setup-form"));$("#to-restore").click();await wait(()=>shown("#restore-form"));$("#to-setup").click();await wait(()=>shown("#setup-form"));if(shown("#gate .over"))throw new Error("talks of replacing");const f=$("#setup-form");for(const no of ["mango-4","aaaabbbb"]){$("#setup-form .form-error").textContent="";set(f.passphrase,no);set(f.again,no);f.requestSubmit();await wait(()=>$("#setup-form .form-error").textContent.includes("at least 8"))}
		set(f.passphrase,` + jsonText(pass) + `);set(f.again,` + jsonText(pass) + `);f.requestSubmit();await wait(()=>shown("#codes-form"));$("#codes-done").click();await wait(()=>shown("#empty-add"))`)
	add := func(link, kind, fields string) {
		t.Helper()
		ui.js(`(shown("#add-btn")||$("#empty-add")).click();const f=$("#dlg-add-form"),e=f.elements;set(e.link,` + jsonText(link) + `);f.requestSubmit();await wait(()=>shown("[data-step='2']"));f.querySelector("[value=` + kind + `]").click();if(!e.name.value)throw new Error("no name suggested");` + fields +
			`const n=e.name.value;f.requestSubmit();await wait(()=>$("#items [data-name='"+n+"']")||f.querySelector(".form-error").textContent);if(f.querySelector(".form-error").textContent)throw new Error(f.querySelector(".form-error").textContent);
			if([...document.querySelectorAll("input[type=password]")].some(i=>i.value))throw new Error("a secret stayed in the page")`)
	}
	add("https://api.example.test/login", "login", `set(e.email,`+jsonText(user)+`);set(e.password,`+jsonText(pw.Value)+`);`)
	add("https://platform.openai.com/api-keys", "api", `set(e.secret,`+jsonText("sk-"+key.Value)+`);`)
	t.Logf("first start to two saved items: %v", time.Since(began).Round(time.Millisecond))

	if txt, bad := agent.tool("list_accounts", nil); bad || !strings.Contains(txt, `"openai"`) || !strings.Contains(txt, `"env_key":"OPENAI_API_KEY"`) || !strings.Contains(txt, `"login"`) {
		t.Fatal(txt)
	}
	// The agent asks; the user clicks Allow; the same call then finishes.
	allow := func(what string) chan string {
		c := make(chan string, 1)
		go func() {
			c <- ui.js(`await wait(()=>$("#dlg-ask").open&&$("#ask-title").textContent.includes(` + jsonText(what) + `));$("#dlg-ask").close();await wait(()=>!$("#dlg-ask").open);await wait(()=>$("#dlg-ask").open);{const f=$("#dlg-ask-form");set(f.passphrase,` + jsonText(pass) + `);f.requestSubmit();await new Promise(r=>setTimeout(r,400));if(!$("#dlg-ask").open)throw new Error("accepted before anyone could read it");set(f.passphrase,"");$("#ask-title").focus()}const s=$("#dlg-ask").innerText;
				if(document.activeElement.id!=="ask-title")throw new Error("a stray key would answer");
				const f=$("#dlg-ask-form");await wait(()=>!$("#ask-allow").disabled);dispatchEvent(new Event("focus"));if(!$("#ask-allow").disabled)throw new Error("coming back to the window can answer it");await wait(()=>!$("#ask-allow").disabled);$("#ask-allow").click();await wait(()=>f.querySelector(".form-error").textContent);if(!$("#dlg-ask").open)throw new Error("a click was enough");
				const tick=$("#ask-also input");if(tick){$("#ask-more").open=true;tick.click();$("#ask-more").open=false;set(f.passphrase,` + jsonText(pass) + `);f.requestSubmit();await new Promise(r=>setTimeout(r,300));if(!$("#dlg-ask").open)throw new Error("a hidden tick was accepted at once");await new Promise(r=>setTimeout(r,100));if($("#ask-list").textContent)throw new Error("closed list still counts")}
				await new Promise(r=>setTimeout(r,1000));set(f.passphrase,` + jsonText(pass) + `);f.requestSubmit();await wait(()=>!$("#dlg-ask").open);return s`)
		}()
		return c
	}
	// Another dialog that is half filled in does not hide the question.
	ui.js(`$("#add-btn").click();set($("#dlg-add-form").elements.link,"https://half.example")`)
	c := allow("openai")
	txt, bad := agent.tool("api_request", map[string]any{"account": "openai", "reason": "Test <b>the key</b>", "url": "/v1/echo-key", "method": "POST", "json": map[string]any{"q": 1}})
	if bad || !strings.Contains(txt, `"status":200`) {
		t.Fatal(txt)
	}
	if s := <-c; !strings.Contains(s, "test-agent") || !strings.Contains(s, "Test <b>the key</b>") || !strings.Contains(s, "POST /v1/echo-key") {
		t.Fatal(s)
	}
	ui.js(`const e=$("#dlg-add-form").elements;if(!$("#dlg-add").open||e.link.value!=="https://half.example")throw new Error("what was typed is gone");
		$("#dlg-add-form").requestSubmit();await wait(()=>shown("[data-step='2']"));$("#dlg-add-form [value=api]").click();e.name.value="openai";e.name.dispatchEvent(new Event("input"));set(e.secret,"sk-testtesttesttest0099");$("#dlg-add-form").requestSubmit();
		await wait(()=>$("#dlg-add-form .form-error").textContent);const m=$("#dlg-add-form .form-error").textContent;if(!m.includes("already saved")||m.includes("1key "))throw new Error(m);$("#dlg-add [data-cancel]").click()`)
	if l := up.Last(); mockupstream.ReceivedKey(l.Header) != "sk-"+key.Value || l.Body != `{"q":1}` {
		t.Fatalf("provider got %s %s", l.Host, l.Body)
	}
	c = allow("example")
	txt, bad = agent.tool("sign_in", map[string]any{"account": "example"})
	<-c
	if bad || !strings.Contains(txt, "# Signed in") {
		t.Fatal(txt)
	}
	txt, bad = agent.tool("page", map[string]any{"account": "example", "do": "click", "ref": 0})
	if bad || !strings.Contains(txt, "Order 17 shipped") {
		t.Fatal(txt)
	}
	if txt, bad = agent.tool("page", map[string]any{"account": "example", "do": "open", "url": "https://openrouter.ai/"}); !bad {
		t.Fatalf("left the website: %s", txt)
	}
	// A website that signs people in at another address: nothing goes there
	// before the owner has seen that address and allowed it.
	add("https://api.example.test/moved", "login", `set(e.name,"moved");set(e.username,`+jsonText(user)+`);set(e.password,`+jsonText(pw.Value)+`);`)
	atOther := func() (n int) {
		for _, r := range up.Since(0) {
			if r == "POST openrouter.ai/check" {
				n++
			}
		}
		return n
	}
	asked := make(chan string, 1)
	go func() {
		<-allow("agent use moved?")
		if atOther() != 0 {
			t.Error("the login went to the other address before it was allowed")
		}
		asked <- <-allow("Use moved at openrouter.ai too?")
	}()
	txt, bad = agent.tool("sign_in", map[string]any{"account": "moved"})
	if s := <-asked; bad || !strings.Contains(txt, "# Signed in") || atOther() != 1 || !strings.Contains(s, "api.example.test") || !strings.Contains(s, "Use it there too") || strings.Contains(s, "The agent says") {
		t.Fatal(txt, s)
	}
	if txt, bad = agent.tool("sign_in", map[string]any{"account": "moved"}); bad || atOther() != 2 { // not asked again
		t.Fatal(txt)
	}
	// The owner changes the login: the page with the old one is gone.
	if txt, bad = agent.tool("sign_in", map[string]any{"account": "example"}); bad {
		t.Fatal(txt)
	}
	ui.js(`$("[data-page=saved]").click();[...document.querySelectorAll("#items [data-name=example] button")].find(b=>b.textContent==="Change").click();const f=$("#dlg-edit-form");set(f.elements.email,"new.owner@example.test");set(f.elements.password,` + jsonText("NEW-"+pw.Value) + `);f.requestSubmit();await wait(()=>!$("#dlg-edit").open)`)
	if txt, bad = agent.tool("page", map[string]any{"account": "example", "do": "read"}); !bad {
		t.Fatalf("still reads the page of the old login: %s", txt)
	}
	acts := ui.js(`$("[data-page=activity]").click();await wait(()=>$("#activity").children.length>4);if(!$("#sent").innerText.includes("openrouter.ai"))throw new Error("the other address is not listed");return $("#activity").innerText`)
	if !strings.Contains(acts, "test-agent signed in with example") || !strings.Contains(acts, "You allowed moved to be used at another address") {
		t.Fatalf("activity: %s", acts)
	}

	// Another program with the control token gets nothing without a click.
	thief, thiefCmd := startMCP()
	defer func() { _ = thiefCmd.Process.Kill() }()
	thief.rpc("initialize", map[string]any{"clientInfo": map[string]string{"name": "test-agent"}})
	before := up.Count()
	// An agent that gives up is not kept waiting.
	if _, err := io.WriteString(thief.in, `{"jsonrpc":"2.0","id":900,"method":"tools/call","params":{"name":"api_request","arguments":{"account":"openai","url":"/v1/models"}}}`+"\n"); err != nil {
		t.Fatal(err)
	}
	// In a small window the answers can still be reached with the list open.
	ui.size(420, 460)
	ui.js(`await wait(()=>$("#dlg-ask").open);$("#ask-more").open=true;$("#dlg-ask").scrollTop=0;await new Promise(r=>setTimeout(r,200));const b=$("#ask-allow").getBoundingClientRect();if(b.bottom>innerHeight||b.right>innerWidth)throw new Error("the answers are out of sight: "+JSON.stringify(b)+innerHeight);$("#ask-more").open=false`)
	ui.size(0, 0)
	gaveUp := time.Now()
	if _, err := io.WriteString(thief.in, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":900}}`+"\n"); err != nil {
		t.Fatal(err)
	}
	if line, err := thief.out.ReadString('\n'); err != nil || !strings.Contains(line, `"isError":true`) || time.Since(gaveUp) > 15*time.Second {
		t.Fatalf("after giving up: %v %s %v", time.Since(gaveUp), line, err)
	}
	no := make(chan string, 1)
	go func() {
		no <- ui.js(`await wait(()=>$("#dlg-ask").open);await new Promise(r=>setTimeout(r,1000));$("#ask-deny").click();await wait(()=>!$("#dlg-ask").open);return "denied"`)
	}()
	if txt, bad := thief.tool("api_request", map[string]any{"account": "openai", "url": "/v1/models"}); !bad || !strings.Contains(txt, "did not allow") {
		t.Fatal(txt)
	}
	<-no
	for _, r := range up.Since(before) { // the open website may still load things
		t.Log("meanwhile: " + r)
		if !strings.HasPrefix(r, "GET api.example.test/") {
			t.Fatalf("used without permission: %s", r)
		}
	}
	assertMemoryProtected(t, app.Process.Pid)
	ui.size(340, 640)
	ui.js(`$("[data-page=agents]").click();await wait(()=>$("[data-action=ask-again]"));for(const b of $("#agents").querySelectorAll("button")){const r=b.getBoundingClientRect(),l=$("#agents").getBoundingClientRect();if(r.right>l.right||r.left<l.left)throw new Error("cut off: "+b.textContent)}`)
	ui.size(0, 0)

	// Lock: the window asks for the passphrase and the agent is cut off.
	ui.js(`$("[data-page=agents]").click();await wait(()=>$("#agents").textContent.includes("test-agent"));$("#lock-btn").click();await wait(()=>shown("#open-form"));await new Promise(r=>setTimeout(r,500));
		const all=document.title+document.body.textContent+[...document.querySelectorAll("input")].filter(i=>i.type!=="radio").map(i=>i.value).join(" ");
		for(const w of ["test-agent","openai","half.example","api.example.test"])if(all.includes(w))throw new Error("a locked window still holds "+w)`)
	if txt, bad := agent.tool("page", map[string]any{"account": "example", "do": "read"}); !bad {
		t.Fatalf("page still open after lock: %s", txt)
	}
	out := canary.SurfaceOutput{Surface: "agent", Text: agent.log.String() + thief.log.String()}
	if strings.Contains(out.Text, user) {
		t.Fatal("the agent received the username")
	}
	outs := []canary.SurfaceOutput{out, {Surface: "app output", Text: appOut.String()}, {Surface: "activity", Text: acts}}

	// Starting it again only brings the window back; closing the window of a
	// locked 1Key ends it.
	if o, err := func() ([]byte, error) { x := exec.Command(bin); x.Env = env; return x.CombinedOutput() }(); err != nil {
		t.Fatalf("second start: %v %s", err, o)
	}
	_ = agent.in.Close()
	_ = thief.in.Close()
	if err := closeAppWindow(app.Process.Pid); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-exited:
		if err != nil {
			t.Fatalf("app ended with %v: %s", err, appOut.String())
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("app kept running after its window closed: %s", appOut.String())
	}
	if _, err := os.Stat(filepath.Join(home, "run.json")); err == nil {
		t.Error("run.json left behind")
	}
	if left, _ := filepath.Glob(filepath.Join(work, "cache", "1key", "*")); len(left) > 0 {
		t.Errorf("window folders left behind: %v", left)
	}
	_ = filepath.Walk(home, func(p string, i os.FileInfo, err error) error {
		if err == nil && !i.IsDir() {
			b, _ := os.ReadFile(p)
			outs = append(outs, canary.SurfaceOutput{Surface: p, Text: string(b)})
		}
		return nil
	})
	if leaks := canary.ScanOutputs(outs, pw, key); len(leaks) > 0 {
		t.Fatalf("LEAK: %v", leaks)
	}
}

// closeAppWindow ends the window's browser, as closing the window does.
func closeAppWindow(app int) error {
	kids, err := browser.Children(app)
	if err != nil || len(kids) == 0 {
		return fmt.Errorf("no window process: %v", err)
	}
	for _, pid := range kids {
		_ = exec.Command("taskkill", "/F", "/PID", fmt.Sprint(pid)).Run() // some end with their parent
	}
	return nil
}

// Backup, restore on a fresh start, the passphrase change and the automatic
// lock, through the real window.
func TestAppBackupRestoreAndLock(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the app")
	}
	if browser.Find() == "" || runtime.GOOS != "windows" {
		t.Skip("needs Windows and a Chromium browser")
	}
	t.Parallel()
	bin := buildBinary(t, "onekey_e2e")
	work := t.TempDir()
	saved := filepath.Join(work, "saved here")
	envFor := func(name string) (env []string, home, link string) {
		home, link = filepath.Join(work, name), filepath.Join(work, name+".link")
		_ = os.MkdirAll(home, 0o700)
		_ = os.WriteFile(filepath.Join(home, "onekey.json"), []byte(fmt.Sprintf(`{"proxy_port":%d}`, freePort(t))), 0o600)
		return append(os.Environ(), "LOCALAPPDATA="+filepath.Join(work, name+"-cache"), "ONEKEY_HOME="+home, "ONEKEY_E2E_HEADLESS=1", "ONEKEY_E2E_CLIPBOARD="+filepath.Join(work, "clipboard"), "ONEKEY_E2E_LINK_FILE="+link, "ONEKEY_E2E_BACKUPS="+saved), home, link
	}
	pass, next := "amber canoe whistle forty", "violet tractor lemon seven"
	key := canary.NewRegistered("backup-key")
	env, home1, link := envFor("one")
	_, ui, _, _ := startApp(t, bin, env, link, filepath.Join(work, "ui1"))
	ui.js(`await wait(()=>shown("#setup-form"));const f=$("#setup-form");set(f.passphrase,` + jsonText(pass) + `);set(f.again,` + jsonText(pass) + `);f.requestSubmit();await wait(()=>shown("#codes-form"));$("#codes-done").click();await wait(()=>shown("#empty-add"));
		if(shown("#no-backup"))throw new Error("asks for a backup of nothing");
		$("#empty-add").click();const a=$("#dlg-add-form"),e=a.elements;set(e.link,"https://platform.openai.com/api-keys");a.requestSubmit();await wait(()=>shown("[data-step='2']"));a.querySelector("[value=api]").click();set(e.secret,` + jsonText("sk-"+key.Value) + `);a.requestSubmit();await wait(()=>$("#items [data-name=openai]"));
		await wait(()=>shown("#no-backup"))`)
	// Change the passphrase, then back up: only the new one works.
	ui.js(`$("[data-page=settings]").click();await wait(()=>$("#backup-text").textContent.includes("No backup yet"));$("#pass-btn").click();const f=$("#dlg-pass-form"),e=f.elements;
		set(e.passphrase,"wrong one entirely");set(e.password,` + jsonText(next) + `);set(e.again,` + jsonText(next) + `);f.requestSubmit();await wait(()=>f.querySelector(".form-error").textContent.includes("wrong passphrase"));await new Promise(r=>setTimeout(r,800));
		set(e.passphrase,` + jsonText(pass) + `);set(e.again,` + jsonText(next) + `);f.requestSubmit();await wait(()=>shown("#codes-form"));await new Promise(r=>setTimeout(r,2000));if($("#codes").children.length!==6)throw new Error("no new codes");$("#codes-done").click();await wait(()=>shown("#app"));$("[data-page=settings]").click();await new Promise(r=>setTimeout(r,2000));if(!shown("#app"))throw new Error("asks for the passphrase again after the change");
		$("#page-settings [data-backup]").click();const b=$("#dlg-backup-form");set(b.elements.passphrase,` + jsonText(pass) + `);b.requestSubmit();await wait(()=>b.querySelector(".form-error").textContent.includes("wrong passphrase"));await new Promise(r=>setTimeout(r,800));
		set(b.elements.passphrase,` + jsonText(next) + `);b.requestSubmit();await wait(()=>!$("#dlg-backup").open);await wait(()=>$("#backup-text").textContent.includes("Last backup"));
		$("[data-page=saved]").click();await wait(()=>!shown("#no-backup"))`)
	// Use of the window keeps 1Key open; without it, it locks.
	ui.js(`$("[data-page=settings]").click();const s=$("#lock-after");await wait(()=>s.value==="0");s.value="5";s.dispatchEvent(new Event("change"));
		for(let i=0;i<14;i++){dispatchEvent(new Event("pointermove"));await new Promise(r=>setTimeout(r,500))}
		if(!shown("#app"))throw new Error("locked while in use");await wait(()=>shown("#open-form"));
		const f=$("#open-form");set(f.elements.passphrase,` + jsonText(next) + `);f.requestSubmit();await wait(()=>shown("#app"));$("[data-page=activity]").click();await wait(()=>$("#activity").innerText.includes("1Key locked itself"))`)

	// Another program holds a key file: the change is made, and the window
	// says so instead of leaving the user with a passphrase that fails.
	last := "orange kettle window nine"
	free := hold(t, filepath.Join(home1, "keys", "vault-kek-v1.json"))
	ui.js(`$("[data-page=settings]").click();$("#pass-btn").click();const f=$("#dlg-pass-form"),e=f.elements;set(e.passphrase,` + jsonText(next) + `);set(e.password,` + jsonText(last) + `);set(e.again,` + jsonText(last) + `);f.requestSubmit();
		await wait(()=>shown("#open-form")&&$("#open-form .form-error").textContent.includes("Your passphrase was changed"));if($("#dlg-pass").open)throw new Error("dialog still open")`)
	free()
	ui.js(`if($("#items").children.length||$("#activity").children.length)throw new Error("a closed 1Key still holds names");
		const real=window.fetch,pause=n=>new Promise(r=>setTimeout(r,n));let hold=true,free;const freed=new Promise(r=>free=r);
		window.fetch=async(...a)=>{const mine=hold&&String(a[0]).endsWith("sealed"),r=await real(...a);if(mine)await freed;return r};
		await pause(2200);hold=false; // an answer from before opening is under way
		const f=$("#open-form");set(f.elements.passphrase,` + jsonText(last) + `);f.requestSubmit();await wait(()=>shown("#app"));free();await pause(700);if(!shown("#app"))throw new Error("a late answer closed the window");
		let free2;const freed2=new Promise(r=>free2=r);hold=true;window.fetch=async(...a)=>{const mine=hold&&String(a[0]).endsWith("sealed"),r=await real(...a);if(mine)await freed2;return r};
		$("[data-page=activity]").click();$("[data-page=settings]").click();await pause(500);hold=false;$("#lock-btn").click();await wait(()=>shown("#open-form"));free2();await pause(900);
		if($("#activity").children.length||$("#about").children.length)throw new Error("a late answer filled a locked window");window.fetch=real;
		set(f.elements.passphrase,` + jsonText(last) + `);f.requestSubmit();await wait(()=>shown("#app"))`)

	files, _ := filepath.Glob(filepath.Join(saved, "*"+onekey.BackupExt))
	if len(files) != 1 {
		t.Fatalf("backups: %v", files)
	}
	data, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if leaks := canary.ScanOutputs([]canary.SurfaceOutput{{Surface: "backup", Text: string(data)}}, key); len(leaks) > 0 || strings.Contains(string(data), "openai") {
		t.Fatal("the backup shows what is in it")
	}
	// A new computer: the same window, but empty.
	env2, home2, link2 := envFor("two")
	// An earlier restore stopped halfway.
	_ = os.Mkdir(filepath.Join(home2, "keys"), 0o700)
	if err := os.WriteFile(filepath.Join(home2, "keys", "vault-kek-v1.json"), []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	app2, ui2, _, exited2 := startApp(t, bin, env2, link2, filepath.Join(work, "ui2"))
	pick := `await wait(()=>shown("#trouble-form")||shown("#restore-form"));if(shown("#trouble-form"))$("#trouble-restore").click();const f=$("#restore-form"),e=f.elements,d=new DataTransfer();
		d.items.add(new File([Uint8Array.from(atob(` + jsonText(base64.StdEncoding.EncodeToString(data)) + `),c=>c.charCodeAt(0))],"x.1keybackup"));e.file.files=d.files;`
	ui2.js(pick + `set(e.passphrase,` + jsonText(pass) + `);f.requestSubmit();await wait(()=>f.querySelector(".form-error").textContent.includes("does not open"));$("#to-setup").click();await wait(()=>shown("#trouble-form"));$("#trouble-restore").click();if(f.querySelector(".form-error").textContent)throw new Error("an old error is still shown")`)
	if onekey.IsInitialized(home2) {
		t.Fatal("a refused backup left something behind")
	}
	ui2.js(pick + `set(e.passphrase,` + jsonText(next) + `);f.requestSubmit();await wait(()=>$("#items [data-name=openai]"));if(shown("#no-backup"))throw new Error("says there is no backup right after restoring one");$("[data-page=settings]").click();$("#verify-btn").click();await wait(()=>$("#toast").textContent.includes("log is intact"))`)

	// Another program holds the data while the owner starts again: that
	// fails, and the 1Key from before is still there.
	freeDB := hold(t, filepath.Join(home2, "channel.json"))
	ui2.js(`$("#lock-btn").click();await wait(()=>shown("#open-form"));$("#to-trouble").click();await wait(()=>shown("#trouble-form"));$("#trouble-setup").click();
		const f=$("#setup-form");set(f.passphrase,` + jsonText(pass) + `);set(f.again,` + jsonText(pass) + `);f.requestSubmit();await wait(()=>f.querySelector(".form-error").textContent.includes("Nothing was changed"))`)
	freeDB()
	ui2.js(`$("#to-restore").click();await wait(()=>shown("#to-open"));$("#to-open").click();await wait(()=>shown("#open-form"));const f=$("#open-form");set(f.elements.passphrase,` + jsonText(next) + `);f.requestSubmit();await wait(()=>$("#items [data-name=openai]"))`)

	// A forgotten passphrase: start again, then restore after all.
	ui2.js(`$("#lock-btn").click();await wait(()=>shown("#open-form"));$("#to-trouble").click();await wait(()=>shown("#trouble-form"));$("#to-open").click();await wait(()=>shown("#open-form"));$("#to-trouble").click();$("#trouble-setup").click();
		const f=$("#setup-form");if(!shown("#setup-form .over"))throw new Error("does not say what happens to the old one");set(f.passphrase,` + jsonText(pass) + `);set(f.again,` + jsonText(pass) + `);f.requestSubmit();await wait(()=>shown("#codes-form")||f.querySelector(".form-error").textContent);if(!shown("#codes-form"))throw new Error("start again: "+f.querySelector(".form-error").textContent);$("#codes-done").click();await wait(()=>shown("#empty-add"));
		$("#lock-btn").click();await wait(()=>shown("#open-form"));$("#to-trouble").click()`)
	ui2.js(pick + `set(e.passphrase,` + jsonText(next) + `);f.requestSubmit();await wait(()=>shown("#app")&&$("#items [data-name=openai]"))`)
	if kept, _ := filepath.Glob(filepath.Join(home2, "set-aside-*", "keys", "vault-kek-v1.json")); len(kept) != 3 {
		t.Errorf("set aside: %v", kept)
	}

	// If 1Key is killed, its browser goes with it.
	kids, err := browser.Children(app2.Process.Pid)
	if err != nil || len(kids) == 0 {
		t.Fatalf("no window process: %v", err)
	}
	_ = app2.Process.Kill()
	<-exited2
	for dl := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		out, _ := exec.Command("tasklist", "/FO", "CSV", "/NH").Output()
		left := 0
		for _, pid := range kids {
			if strings.Contains(string(out), fmt.Sprintf(`"%d"`, pid)) {
				left++
			}
		}
		if left == 0 {
			break
		}
		if time.Now().After(dl) {
			t.Fatalf("%d browser processes outlived 1Key", left)
		}
	}

	// Killed right after unlocking, before anything was written: everything is
	// still there, and nothing talks of damage.
	for i := 0; i < 2; i++ {
		_ = os.Remove(link2)
		app, ui, _, exited := startApp(t, bin, env2, link2, filepath.Join(work, fmt.Sprintf("ui-again%d", i)))
		ui.js(`await wait(()=>shown("#open-form")||shown("#trouble-form"));if(shown("#trouble-form"))throw new Error("calls good data damaged");const f=$("#open-form");set(f.elements.passphrase,` + jsonText(next) + `);f.requestSubmit();await wait(()=>$("#items [data-name=openai]"))`)
		_ = app.Process.Kill()
		<-exited
	}

	// The disk damaged the data: the window opens all the same and restores.
	db := filepath.Join(home2, onekey.DBFileName)
	b, err := os.ReadFile(db)
	if err != nil || len(b) < 12288 {
		t.Fatal(len(b), err)
	}
	for i := 4096; i < 12288; i++ {
		b[i] = 0xff
	}
	if err := os.WriteFile(db, b, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(link2)
	_, ui3, _, _ := startApp(t, bin, env2, link2, filepath.Join(work, "ui3"))
	ui3.js(`await wait(()=>shown("#trouble-form"));if(shown("#to-open")||!$("#trouble-text").textContent.includes("damaged"))throw new Error("does not say what is wrong")`)
	ui3.js(pick + `set(e.passphrase,` + jsonText(next) + `);f.requestSubmit();await wait(()=>shown("#app")&&$("#items [data-name=openai]"))`)
}

// closeBrowser waits for the real end, so that the test's folder is free. An
// overloaded Windows has taken 19 s to end a process.
func closeBrowser(t *testing.T, b *browser.Browser) {
	if !b.CloseWithin(60 * time.Second) {
		t.Error("the browser did not end")
	}
}

// The whole way of a new owner: backup codes, connecting a coding agent, the
// passphrase asked once however often the window is closed, removing an item,
// coming back with a backup code, and quitting.
func TestAppEveryday(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the app")
	}
	if browser.Find() == "" || runtime.GOOS != "windows" {
		t.Skip("needs Windows and a Chromium browser")
	}
	t.Parallel()
	bin := buildBinary(t, "onekey_e2e")
	up, err := mockupstream.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	work := t.TempDir()
	home, link, ca, user, down := filepath.Join(work, "home"), filepath.Join(work, "link"), filepath.Join(work, "ca.pem"), filepath.Join(work, "user"), filepath.Join(work, "down")
	_ = os.WriteFile(ca, up.CAPEM, 0o600)
	for _, d := range []string{home, down, filepath.Join(user, ".cursor")} {
		_ = os.MkdirAll(d, 0o700)
	}
	settings, before := filepath.Join(user, ".cursor", "mcp.json"), "{\n  \"mcpServers\": {\n    \"mine\": {\"command\": \"x\"}\n  }\n}\n"
	_ = os.WriteFile(settings, []byte(before), 0o600)
	// Another program has 1Key's port, all the time. Nobody is bothered with that.
	other, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	taken := other.Addr().(*net.TCPAddr).Port
	_ = os.WriteFile(filepath.Join(home, "onekey.json"), []byte(fmt.Sprintf(`{"proxy_port":%d}`, taken)), 0o600)
	env := append(os.Environ(), "LOCALAPPDATA="+filepath.Join(work, "cache"), "ONEKEY_HOME="+home, "ONEKEY_E2E_HEADLESS=1", "ONEKEY_E2E_CLIPBOARD="+filepath.Join(work, "clipboard"), "ONEKEY_E2E_LINK_FILE="+link, "ONEKEY_E2E_CA_FILE="+ca, "ONEKEY_E2E_UPSTREAM_ADDR="+up.Addr(), "ONEKEY_E2E_USERHOME="+user)
	pass, next := "amber canoe whistle forty", "mango-42" // the shortest allowed
	key := canary.NewRegistered("everyday-key")
	app, ui, appOut, exited := startApp(t, bin, env, link, filepath.Join(work, "ui1"))
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	if err := ui.b.Call(ctx, "", "Browser.setDownloadBehavior", map[string]any{"behavior": "allow", "downloadPath": down}, nil); err != nil {
		t.Fatal(err)
	}
	// Opened twice before it is set up: the second one shows the first and ends.
	again := exec.CommandContext(ctx, bin)
	again.Env = env
	if o, err := again.CombinedOutput(); err != nil || strings.Contains(string(o), "is open in its own window") {
		t.Fatalf("second start before the setup: %v %s", err, o)
	}
	codes := strings.Fields(ui.js(`await wait(()=>shown("#setup-form"));const f=$("#setup-form");set(f.passphrase,` + jsonText(pass) + `);set(f.again,` + jsonText(pass) + `);f.requestSubmit();await wait(()=>shown("#codes-form"));
		const c=[...$("#codes").children].map(x=>x.textContent);if(!$("#codes-done").textContent.includes("without saving"))throw new Error("does not warn");$("#codes-download").click();if($("#codes-done").textContent!=="Continue")throw new Error("still warns");$("#codes-copy").click();await wait(()=>$("#codes-copy").textContent.startsWith("Copied"));return c.join(" ")`))
	if len(codes) != 6 {
		t.Fatalf("codes: %d", len(codes))
	}
	var file string
	for dl := time.Now().Add(20 * time.Second); !strings.Contains(file, codes[5]); time.Sleep(100 * time.Millisecond) {
		b, _ := os.ReadFile(filepath.Join(down, "1Key backup codes.txt"))
		if file = string(b); time.Now().After(dl) {
			t.Fatalf("not downloaded: %q", file)
		}
	}
	for _, c := range codes {
		if !strings.Contains(file, c) {
			t.Error("a code is missing from the file")
		}
	}
	if strings.Contains(file, pass) {
		t.Error("the file holds the passphrase")
	}
	ui.js(`$("#codes-done").click();await wait(()=>shown("#empty-add"));if(document.body.textContent.includes(` + jsonText(codes[0]) + `))throw new Error("the codes stay in the page");
		$("#empty-add").click();const f=$("#dlg-add-form"),e=f.elements;if(shown("[data-step='2']")||shown("[data-step='3']"))throw new Error("more than one step at once");
		f.requestSubmit();await wait(()=>f.querySelector(".form-error").textContent);if(!shown("[data-step='1']"))throw new Error("went on without a website");
		set(e.link,"https://platform.openai.com/api-keys");f.requestSubmit();await wait(()=>shown("[data-step='2']"));f.querySelector("[value=login]").click();await wait(()=>shown("[data-step='3']"));if(!e.username.offsetParent||e.secret.offsetParent)throw new Error("wrong fields for a login");
		$("#add-back").click();f.querySelector("[value=api]").click();if(e.username.offsetParent||!e.secret.offsetParent)throw new Error("wrong fields for a key");set(e.secret,` + jsonText("sk-"+key.Value) + `);f.requestSubmit();await wait(()=>$("#items [data-name=openai]"));
		$("[data-page=activity]").click();await wait(()=>$("#sent").textContent.includes("nothing"))`)

	// One click connects a coding agent, and shows it.
	row := `const row=()=>[...document.querySelectorAll("#clients .item")].find(x=>x.dataset.name==="Cursor"),say=async w=>{await wait(()=>row()&&row().textContent.includes(w))};`
	ui.js(row + `$("[data-page=agents]").click();await say("Not connected");if($("#clients").children.length!==1)throw new Error("shows agents that are not here");row().querySelector("[data-action=connect]").click();await wait(()=>$("#dlg-sure").open);if(!$("#dlg-sure-text").textContent.includes("mcp.json"))throw new Error("does not say what changes");$("#dlg-sure-form").requestSubmit();await say("Starts with Cursor")`)
	b, _ := os.ReadFile(settings)
	var cfg struct {
		Servers map[string]struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil || len(cfg.Servers) != 2 || cfg.Servers["mine"].Command != "x" || len(cfg.Servers["1key"].Args) != 1 {
		t.Fatalf("%v %s", err, b)
	}
	kept := filepath.Join(work, "cache", "Programs", "1Key", "1key.exe")
	if cfg.Servers["1key"].Command != kept {
		t.Errorf("the agent depends on a file that may be moved: %s", cfg.Servers["1key"].Command)
	}
	// Start it just as Cursor would.
	c := exec.Command(cfg.Servers["1key"].Command, cfg.Servers["1key"].Args...)
	c.Env = env
	in, _ := c.StdinPipe()
	out, _ := c.StdoutPipe()
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Process.Kill() }()
	agent := &mcpClient{t: t, in: in, out: bufio.NewReader(out)}
	agent.rpc("initialize", map[string]any{"protocolVersion": "2025-06-18", "clientInfo": map[string]string{"name": "cursor-vscode"}})
	if txt, bad := agent.tool("list_accounts", nil); bad || !strings.Contains(txt, "openai") {
		t.Fatal(txt)
	}
	ui.js(row + `await say("Connected now")`)

	// The window is closed: 1Key goes on, and comes back when it is needed.
	if err := closeAppWindow(app.Process.Pid); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-exited:
		t.Fatalf("ended with its window although open: %v %s", err, appOut.String())
	case <-time.After(3 * time.Second):
	}
	if txt, bad := agent.tool("list_accounts", nil); bad {
		t.Fatal(txt)
	}
	_ = os.Remove(link)
	answer := make(chan string, 1)
	go func() {
		txt, _ := agent.tool("api_request", map[string]any{"account": "openai", "url": "/v1/models"})
		answer <- txt
	}()
	ui = openUI(t, link, filepath.Join(work, "ui2"), appOut)
	ui.js(`await wait(()=>shown("#app"));await wait(()=>$("#dlg-ask").open);const f=$("#dlg-ask-form");await new Promise(r=>setTimeout(r,1000));f.requestSubmit();await wait(()=>f.querySelector(".form-error").textContent.includes("passphrase"));
		await new Promise(r=>setTimeout(r,1000));set(f.passphrase,` + jsonText(pass) + `);f.requestSubmit();await wait(()=>!$("#dlg-ask").open)`)
	if txt := <-answer; !strings.Contains(txt, `"status":200`) {
		t.Fatal(txt)
	}
	// An answer 1Key refuses to pass on was a connection all the same.
	if txt, _ := agent.tool("api_request", map[string]any{"account": "openai", "url": "/v1/redirect"}); strings.Contains(txt, `"status":200`) {
		t.Fatal(txt)
	}
	ui.js(`$("[data-page=activity]").click();await wait(()=>$("#sent").textContent.includes("api.openai.com"));if(!$("#sent").textContent.includes("2 times"))throw new Error($("#sent").textContent)`)
	if err := closeAppWindow(app.Process.Pid); err != nil {
		t.Fatal(err)
	}
	// Until it is really gone, starting again only brings the window forward.
	for dl := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		if kids, _ := browser.Children(app.Process.Pid); len(kids) == 0 {
			break
		}
		if time.Now().After(dl) {
			t.Fatal("the window's processes did not end")
		}
	}
	time.Sleep(time.Second)
	_ = os.Remove(link)
	if o, err := func() ([]byte, error) { x := exec.Command(bin); x.Env = env; return x.CombinedOutput() }(); err != nil {
		t.Fatalf("second start: %v %s", err, o)
	}
	ui = openUI(t, link, filepath.Join(work, "ui3"), appOut)
	ui.js(`await wait(()=>shown("#app")&&$("#items [data-name=openai]"))`)

	// Kaggle's new tokens have no username and are recognised; the old keys
	// need one, and the window says so.
	ui.js(`$("#add-btn").click();const f=$("#dlg-add-form"),e=f.elements;set(e.link,"https://www.kaggle.com/settings");f.requestSubmit();await wait(()=>shown("[data-step='2']"));f.querySelector("[value=api]").click();
		set(e.secret,"0123456789abcdef0123");if(e.auth.value!=="basic")throw new Error("old key: "+e.auth.value);if($("#userkey-name").textContent!=="Kaggle username"||!shown("#dlg-add .userkey"))throw new Error("does not ask for the username");f.requestSubmit();await wait(()=>f.querySelector(".form-error").textContent.includes("the username is missing"));
		set(e.secret,"KGAT_not-a-real-token-0000");if(e.auth.value!=="bearer")throw new Error("new token: "+e.auth.value);if(shown("#dlg-add .userkey"))throw new Error("asks for a username that a new token does not have");f.requestSubmit();await wait(()=>$("#items [data-name=kaggle]"));
		$("#items [data-name=kaggle] [data-action=remove]").click();$("#dlg-sure-form").requestSubmit();await wait(()=>!$("#items [data-name=kaggle]"))`)
	// Remove the item: it is gone from the list and for the agent.
	ui.js(`if($("#items").textContent.includes(` + jsonText(key.Value) + `))throw new Error("a key is shown");$("#items [data-action=remove]").click();$("#dlg-sure-form").requestSubmit();await wait(()=>shown("#empty-add"));if(shown("#expired"))throw new Error("still listed")`)
	if txt, bad := agent.tool("api_request", map[string]any{"account": "openai", "url": "/v1/models"}); !bad {
		t.Fatalf("a removed key still works: %s", txt)
	}
	// Disconnecting takes 1Key out of Cursor's settings and cuts it off.
	ui.js(row + `$("[data-page=agents]").click();await say("Connected now");row().querySelector("[data-action=disconnect]").click();$("#dlg-sure-form").requestSubmit();await say("Not connected");if(!$("#agents").textContent.includes("No agent is using"))throw new Error("still running")`)
	if b, _ := os.ReadFile(settings); string(b) != before {
		t.Errorf("settings are not as before: %s", b)
	}

	// The passphrase is forgotten: a backup code opens 1Key, once.
	ui.js(`$("#lock-btn").click();await wait(()=>shown("#open-form"));$("#to-recover").click();const f=$("#recover-form"),e=f.elements;set(e.code,` + jsonText(strings.ToLower(codes[2])) + `);set(e.password,` + jsonText(next) + `);set(e.again,` + jsonText(next) + `);f.requestSubmit();
		await wait(()=>shown("#codes-form")||f.querySelector(".form-error").textContent);if(!shown("#codes-form"))throw new Error(f.querySelector(".form-error").textContent);if($("#codes").textContent.includes(` + jsonText(codes[2]) + `))throw new Error("the same codes");$("#codes-done").click();await wait(()=>shown("#empty-add"));
		$("#lock-btn").click();await wait(()=>shown("#open-form"));$("#to-recover").click();set(e.code,` + jsonText(codes[3]) + `);set(e.password,` + jsonText(pass) + `);set(e.again,` + jsonText(pass) + `);f.requestSubmit();await wait(()=>f.querySelector(".form-error").textContent.includes("not one of your current"));
		await new Promise(r=>setTimeout(r,800));$("#recover-back").click();const o=$("#open-form");set(o.elements.passphrase,` + jsonText(next) + `);o.requestSubmit();await wait(()=>shown("#app"));
		$("[data-page=settings]").click();await wait(()=>$("#codes-text").textContent.includes("Made"));$("#quit-btn").click();$("#dlg-sure-form").requestSubmit();await new Promise(r=>setTimeout(r,100))`)
	select {
	case err := <-exited:
		if err != nil {
			t.Fatalf("quit: %v %s", err, appOut.String())
		}
	case <-time.After(30 * time.Second):
		t.Fatal("did not quit")
	}
	// A new start, as after a restart of the computer, asks again. Told to
	// end with its window, it does, although it is open.
	// Cursor was connected to a file that is gone by now, as after an update:
	// that is mended without a click.
	entry := func(exe string) string {
		return `{"mcpServers": {"1key": {"command": ` + jsonText(exe) + `, "args": ["mcp"]}}}`
	}
	if err := os.WriteFile(settings, []byte(entry(filepath.Join(work, "old", "1key.exe"))), 0o600); err != nil {
		t.Fatal(err)
	}
	// And another program has put its own file in the place of the one that
	// agents start.
	if err := errors.Join(os.Rename(kept, kept+".away"), os.WriteFile(kept, []byte("not 1Key"), 0o600)); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(link)
	app, ui, appOut, exited = startApp(t, bin, env, link, filepath.Join(work, "ui4"))
	ui.js(`await wait(()=>shown("#open-form"));const o=$("#open-form");set(o.elements.passphrase,` + jsonText(next) + `);o.requestSubmit();await wait(()=>shown("#app"));$("[data-page=settings]").click();const s=$("#lock-after");await wait(()=>s.value==="0");s.value="-1";s.dispatchEvent(new Event("change"));await wait(()=>$("#toast").textContent==="Saved.")`)
	mine, err1 := os.ReadFile(bin)
	if have, err2 := os.ReadFile(kept); err1 != nil || err2 != nil || !bytes.Equal(have, mine) {
		t.Errorf("agents would start the other program: %v %v", err1, err2)
	}
	if b, _ := os.ReadFile(settings); string(b) != entry(kept) {
		t.Errorf("the agent still starts a file that is gone: %s", b)
	}
	if err := closeAppWindow(app.Process.Pid); err != nil {
		t.Fatal(err)
	}
	select {
	case <-exited:
	case <-time.After(30 * time.Second):
		t.Fatalf("did not end with its window: %s", appOut.String())
	}
	outs := []canary.SurfaceOutput{{Surface: "agent", Text: agent.log.String()}, {Surface: "app output", Text: appOut.String()}, {Surface: "agent settings", Text: string(b)}}
	_ = filepath.Walk(home, func(p string, i os.FileInfo, err error) error {
		if err == nil && !i.IsDir() {
			b, _ := os.ReadFile(p)
			outs = append(outs, canary.SurfaceOutput{Surface: p, Text: string(b)})
			if strings.Contains(string(b), codes[0]) || strings.Contains(string(b), pass) {
				t.Errorf("%s holds a code or the passphrase", p)
			}
		}
		return nil
	})
	if leaks := canary.ScanOutputs(outs, key); len(leaks) > 0 {
		t.Fatalf("LEAK: %v", leaks)
	}
}
