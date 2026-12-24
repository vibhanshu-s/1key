package onekey

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"1api.local/core/internal/browser"
	"1api.local/core/internal/canary"
	"1api.local/core/internal/gateway"
	"1api.local/core/internal/mockupstream"
)

// realWindow is the page of 1Key in a real browser, against this process.
type realWindow struct {
	t    *testing.T
	b    *browser.Browser
	sess string
}

func openRealWindow(t *testing.T, s *stack) *realWindow {
	t.Helper()
	b, err := browser.Launch(browser.Options{ProfileDir: filepath.Join(t.TempDir(), "p"), Headless: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var tg struct{ TargetID string }
	var ss struct{ SessionID string }
	if err := b.Call(ctx, "", "Target.createTarget", map[string]any{"url": s.ctlSrv.URL + mustURI(t, s.ctl.NewLoginURL())}, &tg); err != nil {
		t.Fatal(err)
	}
	if err := b.Call(ctx, "", "Target.attachToTarget", map[string]any{"targetId": tg.TargetID, "flatten": true}, &ss); err != nil {
		t.Fatal(err)
	}
	w := &realWindow{t, b, ss.SessionID}
	if err := b.Call(ctx, w.sess, "Emulation.setDeviceMetricsOverride", map[string]any{"width": 460, "height": 820, "deviceScaleFactor": 1, "mobile": false}, nil); err != nil {
		t.Fatal(err)
	}
	for i := 0; ; i++ { // until the redirect to the page is done
		if v, err := w.eval(`return document.readyState==="complete"&&!!$("#gate")`); err == nil && v == "true" {
			return w
		}
		if i > 100 {
			t.Fatal("the page did not load")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (w *realWindow) eval(code string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var r struct {
		Result           struct{ Value any }
		ExceptionDetails json.RawMessage
	}
	src := `(async()=>{const $=q=>document.querySelector(q),pause=n=>new Promise(r=>setTimeout(r,n)),wait=async f=>{for(let i=0;i<150;i++){const v=f();if(v)return v;await pause(100)}throw new Error("timed out: "+f+" on screen: "+document.body.innerText.slice(0,300))};
	const shown=q=>{const e=$(q);return e&&!e.closest(".hidden")&&e},must=(ok,m)=>{if(!ok)throw new Error(m)},set=(e,v)=>{e.value=v;e.dispatchEvent(new Event("input",{bubbles:true}))};` + code + `})()`
	if err := w.b.Call(ctx, w.sess, "Runtime.evaluate", map[string]any{"expression": src, "awaitPromise": true, "returnByValue": true}, &r); err != nil {
		return "", err
	}
	if r.ExceptionDetails != nil {
		return "", fmt.Errorf("window: %s", r.ExceptionDetails)
	}
	return fmt.Sprint(r.Result.Value), nil
}

func (w *realWindow) js(code string) string {
	w.t.Helper()
	v, err := w.eval(code)
	if err != nil {
		w.t.Fatal(err)
	}
	return v
}

// picture writes a screenshot for whoever looks at the design:
// ONEKEY_TEST_PICTURES=<folder>.
func (w *realWindow) picture(name string) {
	dir := os.Getenv("ONEKEY_TEST_PICTURES")
	if dir == "" {
		return
	}
	w.js(`await pause(100);await Promise.race([Promise.all(document.getAnimations().map(a=>a.finished.catch(()=>0))),pause(3000)]);await pause(100)`)
	var r struct{ Data []byte }
	if err := w.b.Call(context.Background(), w.sess, "Page.captureScreenshot", map[string]any{"format": "png"}, &r); err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".png"), r.Data, 0o600); err != nil {
		w.t.Fatal(err)
	}
}

// The session and the username of a key, clicked through in the real page.
func TestSessionInTheRealWindow(t *testing.T) {
	if testing.Short() || browser.Find() == "" {
		t.Skip("needs a Chromium browser")
	}
	s, fb := agentStack(t)
	s.svc.askPatience = 20 * time.Second
	ap, err := gateway.NewProxy(gateway.ProxyOptions{Resolver: s.svc.AgentResolver(), RootCAs: s.up.Pool, DialOverride: s.up.DialOverride, Port: s.port})
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir() // never the real settings of coding agents
	s.ctl.SetApp(AppOptions{AgentProxy: ap, Exe: "1key.exe", Home: func() (string, error) { return home, nil }})
	bed := &sessionBed{projectBed: &projectBed{stack: s, t: t, fb: fb, cl: controlClient(t, s, ""), dir: t.TempDir()}}
	key, mail, next := canary.NewRegistered("window-key"), canary.NewRegistered("window-mail"), canary.NewRegistered("window-next")
	w := openRealWindow(t, s)
	pass, _ := json.Marshal(testPass)
	w.js(`const f=await wait(()=>shown("#open-form"));set(f.elements.passphrase,` + string(pass) + `);f.requestSubmit();await wait(()=>shown("#app"));
		window.failures=[];new MutationObserver(()=>{const t=$("#toast");if(t.classList.contains("err")&&!t.classList.contains("hidden"))failures.push(t.textContent)}).observe($("#toast"),{attributes:true,childList:true})`)
	saveKey := func(name string) string {
		return `const n=` + name + `;f.requestSubmit();await wait(()=>$("#items [data-name='"+n+"']")||f.querySelector(".form-error").textContent);must(!f.querySelector(".form-error").textContent,f.querySelector(".form-error").textContent)`
	}
	open := func(link string) string {
		return `(shown("#add-btn")||$("#empty-add")).click();const f=$("#dlg-add-form"),e=f.elements;set(e.link,"` + link + `");f.requestSubmit();await wait(()=>shown("[data-step='2']"));f.querySelector("[value=api]").click();`
	}
	w.js(open("https://platform.openai.com/api-keys") + `must(!shown("#dlg-add .userkey"),"asks for a username that is not needed");set(e.secret,"sk-` + key.Value + `");` + saveKey(`e.name.value`))

	// With one key saved, a session still means its projects.
	id := bed.connect("agent.exe")
	done := make(chan error, 1)
	go func() { done <- bed.request(id, "openai") }()
	w.js(`await wait(()=>$("#dlg-ask").open);must(shown("#ask-all-row")&&$("#ask-all-name").textContent.includes("Starting your projects"),"no session for a single key");await wait(()=>!$("#ask-deny").disabled);$("#ask-deny").click();await wait(()=>!$("#dlg-ask").open)`)
	if err := <-done; err == nil || err.Error() != ErrDenied.Error() {
		t.Fatal(err)
	}
	if err := s.svc.AskAgain(id); err != nil {
		t.Fatal(err)
	}

	// An unknown website: the box is there; filling it in chooses the method.
	w.js(open("https://api.example.test/keys") + `set(e.name,"mail");must(shown("#dlg-add .userkey")&&shown("#userkey-hint"),"no box for a username");
		set(e.keyuser,"alice");must(e.auth.value==="basic","would not send the username");set(e.keyuser,"");must(e.auth.value==="bearer","still waits for a username");set(e.keyuser,"alice");set(e.secret,"` + mail.Value + `")`)
	w.picture("add-key-with-username")
	w.js(`const f=$("#dlg-add-form");` + saveKey(`"mail"`))
	// A website that is known for it says what to enter, and insists.
	w.js(open("https://console.twilio.com/") + `must($("#userkey-name").textContent==="Account SID"&&e.host.value==="api.twilio.com"&&!shown("#userkey-hint"),$("#userkey-name").textContent+" "+e.host.value);
		set(e.secret,"0123456789abcdef");f.requestSubmit();await wait(()=>f.querySelector(".form-error").textContent.includes("username"));$("#dlg-add [data-cancel]").click()`)
	w.js(open("https://app.mailgun.com/") + `must(e.keyuser.value==="api","the fixed username is not filled in");$("#dlg-add [data-cancel]").click()`)

	// The one question.
	go func() { done <- bed.request(id, "openai") }()
	w.js(`await wait(()=>$("#dlg-ask").open);must(!$("#ask-all").checked&&shown("#ask-all-row"),"must be offered, and off");must(shown("#ask-more"),"no choice of single items");await wait(()=>!$("#ask-allow").disabled)`)
	w.picture("question")
	said := w.js(`$("#ask-all").click();must($("#ask-allow").disabled,"no time to read what changed");must(!shown("#ask-more"),"two lists at once");await pause(200);return $("#dlg-ask").innerText`)
	w.picture("question-everything")
	for _, x := range []string{"will also allow: mail", "start your projects", "Allow all 2", "This session ends"} {
		if !strings.Contains(said, x) {
			t.Errorf("the question does not say %q: %s", x, said)
		}
	}
	// It fits a small window: the answers stay in reach.
	w.js(`await wait(()=>!$("#ask-allow").disabled);const b=$("#ask-allow").getBoundingClientRect();must(b.bottom<=innerHeight&&b.right<=innerWidth,"the answers are out of sight");
		const f=$("#dlg-ask-form");set(f.elements.passphrase,` + string(pass) + `);f.requestSubmit();await wait(()=>!$("#dlg-ask").open)`)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := bed.request(id, "mail"); err != nil {
		t.Fatalf("asked again: %v", err)
	}
	if got := mockupstream.ReceivedKey(s.up.Last().Header); !strings.Contains(s.up.Last().Header.Get("Authorization"), base64.StdEncoding.EncodeToString([]byte("alice:"+mail.Value))) {
		t.Fatalf("the username did not go with the key (%d)", len(got))
	}
	bed.exe = filepath.Join(bed.dir, "npm.cmd")
	s.svc.ownProgram = anyProgram
	if err := bed.prepare(id, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := bed.start("agent.exe", nil); err != nil {
		t.Fatal(err)
	}

	// The window shows the session; a new key keeps its username.
	w.js(`$("[data-page=agents]").click();await wait(()=>$("#agents").textContent.includes("Allowed for this session"));await pause(400)`)
	w.picture("agents")
	w.js(`$("[data-page=saved]").click();[...document.querySelectorAll("#items [data-name=openai] button")].find(b=>b.textContent==="Change").click();must(!shown("#dlg-edit .userkey"),"a username for a key without one");$("#dlg-edit [data-cancel]").click();
		[...document.querySelectorAll("#items [data-name=mail] button")].find(b=>b.textContent==="Change").click();must(shown("#dlg-edit .userkey"),"no username to change");
		const f=$("#dlg-edit-form");set(f.elements.secret,"` + next.Value + `");f.requestSubmit();await wait(()=>!$("#dlg-edit").open||f.querySelector(".form-error").textContent);must(!$("#dlg-edit").open,f.querySelector(".form-error").textContent)`)
	if got := savedSecret(t, s.svc, "mail"); got != "alice:"+next.Value {
		t.Fatal("the new key lost its username")
	}
	// The way it is sent can be corrected without having the key again.
	change := func(code string) string {
		return `[...document.querySelectorAll("#items [data-name=mail] button")].find(b=>b.textContent==="Change").click();const f=$("#dlg-edit-form"),e=f.elements,pick=v=>{e.auth.value=v;e.auth.dispatchEvent(new Event("change",{bubbles:true}))};$("#edit-method").open=true;` + code + `
			f.requestSubmit();await wait(()=>!$("#dlg-edit").open||f.querySelector(".form-error").textContent);must(!$("#dlg-edit").open,f.querySelector(".form-error").textContent);await pause(300)`
	}
	w.js(change(`must(e.auth.value==="basic","shows another method");pick("word");must(!shown("#dlg-edit .userkey")&&shown("#dlg-edit .slot"),"wrong boxes");set(e.slot,"Bot");`))
	if got := savedSecret(t, s.svc, "mail"); got != next.Value {
		t.Fatal("the key changed with its method")
	}
	w.js(`[...document.querySelectorAll("#items [data-name=openai] button")].find(b=>b.textContent==="Change").click();must(!shown("#edit-method"),"a method for a provider with one");$("#dlg-edit [data-cancel]").click();
		[...document.querySelectorAll("#items [data-name=mail] button")].find(b=>b.textContent==="Change").click();$("#edit-method").open=true;const c=$("#dlg-edit-form").elements;must(c.auth.value==="word"&&c.slot.value==="Bot","shows another method: "+c.auth.value+" "+c.slot.value)`)
	w.picture("change-method")
	w.js(`const d=$("#dlg-edit"),s=d.querySelector("#dlg-edit-form button[type=submit]")||d.querySelector("#dlg-edit-form .primary");for(const x of [$("#dlg-edit-form").elements.slot,s]){x.scrollIntoView({block:"nearest"});const b=x.getBoundingClientRect();must(b.width>0&&b.top>=0&&b.bottom<=innerHeight&&b.right<=innerWidth,"out of reach: "+x.outerHTML)}`)
	w.picture("change-method-end")
	w.js(`$("#dlg-edit [data-cancel]").click()`)
	w.js(change(`pick("basic");must(shown("#dlg-edit .userkey"),"no box for the username");set(e.keyuser,"alice");`))
	if got := savedSecret(t, s.svc, "mail"); got != "alice:"+next.Value {
		t.Fatal("the username was not put back")
	}
	w.js(open("https://elevenlabs.io/app") + `must(e.host.value==="api.elevenlabs.io"&&e.auth.value==="header"&&e.slot.value==="xi-api-key","wrong method: "+e.auth.value+" "+e.slot.value);$("#dlg-add [data-cancel]").click()`)
	w.js(open("https://discord.com/developers") + `must(e.auth.value==="word"&&e.slot.value==="Bot","wrong method: "+e.auth.value+" "+e.slot.value);$("#dlg-add [data-cancel]").click()`)
	acts := w.js(`$("[data-page=activity]").click();await wait(()=>$("#activity").children.length>4);return $("#activity").innerText`)
	if !strings.Contains(acts, "for its session") || !strings.Contains(acts, "robot may start") {
		t.Errorf("activity: %s", acts)
	}
	html := w.js(`return document.documentElement.outerHTML+[...document.querySelectorAll("input")].map(i=>i.value).join(" ")`)
	if leaks := canary.ScanOutputs([]canary.SurfaceOutput{{Surface: "window", Text: html}}, key, mail, next); len(leaks) > 0 {
		t.Fatalf("LEAK: %v", leaks)
	}

	// Disconnect ends it, and the tick does not stay for the next question.
	w.js(`$("[data-page=agents]").click();(await wait(()=>$("#agents [data-action=end]"))).click();await wait(()=>!$("#agents [data-action=end]"))`)
	id = bed.connect("agent.exe")
	go func() { done <- bed.request(id, "mail") }()
	w.js(`await wait(()=>$("#dlg-ask").open);must(!$("#ask-all").checked,"the tick stayed");await wait(()=>!$("#ask-deny").disabled);$("#ask-deny").click();await wait(()=>!$("#dlg-ask").open)`)
	if err := <-done; err == nil || err.Error() != ErrDenied.Error() {
		t.Fatal(err)
	}
	if v := w.js(`return failures.join(" | ")`); v != "" {
		t.Fatalf("the window reported errors: %s", v)
	}
}
