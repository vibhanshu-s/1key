package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"1api.local/core/internal/browser"
	"1api.local/core/internal/logx"
	"1api.local/core/internal/onekey"
)

// The app's own window works with nothing listening for it: its page and calls
// use the private pipe. Setting up 1Key and saving a key and a login need no internet.
func TestWindowNeedsNoPort(t *testing.T) {
	if browser.Find() == "" || runtime.GOOS != "windows" {
		t.Skip("needs Windows and a Chromium browser")
	}
	home := filepath.Join(t.TempDir(), "home")
	t.Setenv("ONEKEY_HOME", home)
	t.Setenv("LOCALAPPDATA", t.TempDir())
	_ = os.MkdirAll(home, 0o700)
	lg, _ := logx.New(io.Discard, logx.Options{Level: logx.LevelWarn})
	win := &appWindow{gone: make(chan struct{}, 1)}
	old := tuneWindow
	tuneWindow = func(o *browser.Options) { o.Headless = true }
	defer func() { tuneWindow = old }()
	s, err := newServer(home, onekey.Config{ProxyPort: freePort(t)}, lg, nil, func() {}, func() {}, func(s *server) { win.srv = s })
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	for _, h := range s.http { // no port at all from here on
		_ = h.Close()
	}
	if err := win.show(); err != nil {
		t.Fatal(err)
	}
	defer func() { win.b.Close() }()
	eval := func(code string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()
		out, err := win.w.Eval(ctx, `(async()=>{const $=q=>document.querySelector(q),shown=q=>{const e=$(q);return e&&!e.closest(".hidden")&&e},wait=async f=>{for(let i=0;i<200;i++){const v=f();if(v)return v;await new Promise(r=>setTimeout(r,100))}throw new Error("timed out: "+f+" "+document.body.innerText.slice(0,200))};`+code+`})()`)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	eval(`await wait(()=>shown("#setup-form"));const f=$("#setup-form").elements;f.passphrase.value=f.again.value="amber canoe whistle forty";$("#setup-form").requestSubmit();
		await wait(()=>shown("#codes-form"));$("#codes-done").click();await wait(()=>shown("#empty-add"))`)
	add := func(link, kind, set string) {
		eval(`(shown("#add-btn")||$("#empty-add")).click();const f=$("#dlg-add-form"),e=f.elements;e.link.value="` + link + `";f.requestSubmit();await wait(()=>shown("[data-step='2']"));f.querySelector("[value=` + kind + `]").click();` +
			set + `;const n=e.name.value;f.requestSubmit();await wait(()=>f.querySelector(".form-error").textContent||[...document.querySelectorAll("#items .item")].some(i=>i.dataset.name===n));const m=f.querySelector(".form-error").textContent;if(m)throw new Error(m)`)
	}
	add("https://platform.openai.com/api-keys", "api", `e.secret.value="sk-offlineofflineoffline0001"`)
	add("https://shop.example.test/login", "login", `e.username.value="me@example.test";e.password.value="correct horse"`)
	if got := eval(`let r="reached";try{await fetch("http://127.0.0.1:` + strings.TrimPrefix(s.ri.ControlAddr, "127.0.0.1:") + `/",{mode:"no-cors"})}catch(_){r="blocked"}return r+" "+location.origin`); got != "blocked https://1key.invalid" {
		t.Errorf("window: %s", got)
	}
	// Locking reaches the window, and a page without its token gets nothing.
	s.svc.Load().Lock()
	eval(`await wait(()=>shown("#open-form"))`)
	p := s.ctl.OpenWindow()
	if p.Call(context.Background(), []byte(`{"id":1,"token":"","method":"GET","path":"state"}`)) != nil {
		t.Error("a call without a page's token was answered")
	}
}
