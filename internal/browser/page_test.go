package browser

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	user = "owner@example.test"
	pass = `p"ss <w>ord&9'x`
)

var shared *Browser

func TestMain(m *testing.M) {
	if Find() != "" {
		dir, _ := os.MkdirTemp("", "1key-browser-test")
		prepareTest()
		b, err := Launch(Options{ProfileDir: filepath.Join(dir, "p"), Headless: true})
		if err != nil {
			fmt.Fprintln(os.Stderr, "launch:", err)
			os.Exit(1)
		}
		shared = b
		code := m.Run()
		b.Close()
		os.Exit(code)
	}
	os.Exit(m.Run())
}

// site is a small website with several styles of sign-in. Sites on localhost
// are plain HTTP; 1Key itself only saves https links.
func site(t *testing.T) (*httptest.Server, func() []string) {
	var mu sync.Mutex
	var got []string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p := r.URL.Query().Get("p"); p != "" {
			mu.Lock()
			got = append(got, "TYPED "+p)
			mu.Unlock()
		}
		if b, _ := io.ReadAll(r.Body); len(b) > 0 {
			mu.Lock()
			got = append(got, "ELSEWHERE "+string(b))
			mu.Unlock()
		}
		fmt.Fprint(w, `<form><input name=user><input type=password name=pw><button>Sign in</button></form>`)
	}))
	t.Cleanup(other.Close)
	page := func(b string) string { return "<!doctype html><title>Shop</title><body>" + b }
	h := http.NewServeMux()
	h.HandleFunc("/plain", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, page(`<h1>Welcome</h1><input name=search placeholder=Search><form method=post action=/check><label>Email <input name=user type=email></label><input name=pw type=password><button>Sign in</button></form>`))
	})
	h.HandleFunc("/check", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		got = append(got, r.PostForm.Get("user")+"|"+r.PostForm.Get("pw"))
		if strings.Contains(r.PostForm.Get("server"), "evil") || r.URL.RawQuery != "" {
			got = append(got, "WRONG PLACE")
		}
		mu.Unlock()
		if r.PostForm.Get("pw") != pass {
			fmt.Fprint(w, page(`<p>Wrong password: `+r.PostForm.Get("pw")+`</p><form method=post action=/check><input name=user><input type=password name=pw><button>Sign in</button></form>`))
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "s", Value: "1", Path: "/"})
		http.Redirect(w, r, "/home", 303)
	})
	h.HandleFunc("/home", func(w http.ResponseWriter, r *http.Request) {
		if _, err := r.Cookie("s"); err != nil {
			fmt.Fprint(w, page("signed out"))
			return
		}
		fmt.Fprint(w, page(`<h1>Orders</h1><p>3 open</p><a href=/order target=_blank>First order</a><input aria-label=Note><select aria-label=Sort><option>New<option>Old</select><button onclick="this.innerText='Saved '+document.querySelector('input').value+document.querySelector('select').value">Save</button><a href="javascript:alert(1)">odd</a><p hidden>secret text</p>`))
	})
	h.HandleFunc("/order", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, page(`<h1>Order 1</h1>`+strings.Repeat("<p>line of text</p>", 3000)+"<p>THE END</p>"))
	})
	h.HandleFunc("/steps", func(w http.ResponseWriter, r *http.Request) { // username first, password later, no <form>
		fmt.Fprint(w, page(`<main id=m><input id=identifier><button id=n>Next</button></main><script>
		n.onclick=()=>{const u=identifier.value;setTimeout(()=>{m.innerHTML='<input type=password id=pw><button id=g>Log in</button>';
		g.onclick=()=>fetch('/check',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({user:u,pw:pw.value})}).then(()=>location='/home')},500)}</script>`))
	})
	h.HandleFunc("/moved", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, 302) })
	h.HandleFunc("/signup", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, page(`<form><input name=user><input type=password><input type=password><button>Create</button></form>`))
	})
	h.HandleFunc("/import", func(w http.ResponseWriter, r *http.Request) { // review M2
		fmt.Fprint(w, page(`<form method=post action=/check><input name=from aria-label=Source value=https://elsewhere.example.test/x.git><input name=user><input type=password name=pw><button>Import</button></form>`))
	})
	h.HandleFunc("/away", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, page(`<form method=post action=https://evil.example.test/x><input name=user><input type=password name=pw><button>Sign in</button></form>`))
	})
	h.HandleFunc("/get", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, page(`<form method=GET action=/check><input name=user><input type=password name=pw><button>Sign in</button></form>`))
	})
	h.HandleFunc("/server", func(w http.ResponseWriter, r *http.Request) { // review 2, MF3
		fmt.Fprint(w, page(`<form method=post action=/check><input name=server value="`+html.EscapeString(r.URL.Query().Get("server"))+`"><input name=user><input type=password name=pw><button>Log in</button></form>`))
	})
	h.HandleFunc("/news", func(w http.ResponseWriter, r *http.Request) { // review 2, MF7
		fmt.Fprint(w, page(`<button>Sign in</button><form method=post action=/check><p>Subscribe to our newsletter</p><input type=email name=user><button>Continue</button></form>`))
	})
	h.HandleFunc("/ext", func(w http.ResponseWriter, r *http.Request) { // review 2, SF3: usual extras
		fmt.Fprint(w, page(`<form action="javascript:void(0)" onsubmit="fetch('/check',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams(new FormData(this))}).then(()=>location='/home');return false">
			<input name=company placeholder="Company (optional)"><input type=hidden name=csrf value=1><input name=user><input type=password name=pw autocomplete=new-password><input name=code placeholder="One-time code"><label><input type=checkbox>Remember me</label><button>Log in</button></form>`))
	})
	// Review 3: email first, then a page that shows it again; other sign-in
	// buttons nearby; a real sign-in that also mentions subscribing.
	h.HandleFunc("/two/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			_ = r.ParseForm()
			fmt.Fprint(w, page(`<form method=post action=/check><input name=user value="`+html.EscapeString(r.PostForm.Get("user"))+`" `+strings.TrimPrefix(r.URL.Path, "/two/")+`><input type=password name=pw><button>Sign in</button></form>`+
				`<script>document.forms[0].addEventListener("formdata",e=>e.formData.set("user",document.querySelector("[name=user]").value))</script>`))
			return
		}
		fmt.Fprint(w, page(`<form method=post><label>Email <input name=user type=email></label><button>Continue</button></form>`))
	})
	h.HandleFunc("/google", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, page(`<form method=post action=/check><button formaction=/order>Continue with Google</button><button formaction=/order>Sign in with a passkey</button><input name=user><input type=password name=pw><button>Sign in</button><button formaction=/order>Forgot password?</button></form>`))
	})
	h.HandleFunc("/paper", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			http.Redirect(w, r, "/plain", 303)
			return
		}
		fmt.Fprint(w, page(`<form method=post><h2>Log in</h2><input type=email name=user><button>Continue</button><p>Not a subscriber? Subscribe to us</p></form>`))
	})
	h.HandleFunc("/nomethod", func(w http.ResponseWriter, r *http.Request) { // review 2, SF2
		fmt.Fprint(w, page(`<form action=/check><input name=user><input type=password name=pw><button>Log in</button></form>`))
	})
	h.HandleFunc("/btnget", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, page(`<form method=post action=/check><input name=user><input type=password name=pw><button formmethod=get>Log in</button></form>`))
	})
	h.HandleFunc("/btnaway", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, page(`<form method=post action=/check><input name=user><input type=password name=pw><button formaction=https://evil.example.test/>Log in</button></form>`))
	})
	h.HandleFunc("/json", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			var b struct{ User, PW string }
			_ = json.NewDecoder(r.Body).Decode(&b)
			mu.Lock()
			got = append(got, b.User+"|"+b.PW)
			mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: "s", Value: "1", Path: "/"})
			return
		}
		fmt.Fprint(w, page(`<form onsubmit="fetch('/json',{method:'POST',body:JSON.stringify({user:u.value,pw:w.value})}).then(()=>location='/home');return false"><input id=u name=user><input id=w type=password><button>Log in</button></form>`))
	})
	h.HandleFunc("/multi", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			mu.Lock()
			got = append(got, r.FormValue("user")+"|"+r.FormValue("pw"))
			mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: "s", Value: "1", Path: "/"})
			http.Redirect(w, r, "/home", 303)
			return
		}
		fmt.Fprint(w, page(`<form method=post enctype=multipart/form-data><input name=user><input type=password name=pw><button>Log in</button></form>`))
	})
	h.HandleFunc("/scrambled", func(w http.ResponseWriter, r *http.Request) { // changes the password in the page
		if r.Method == "POST" {
			_ = r.ParseForm()
			b, _ := base64.StdEncoding.DecodeString(r.PostForm.Get("x"))
			if string(b) == pass {
				mu.Lock()
				got = append(got, r.PostForm.Get("user")+"|"+string(b))
				mu.Unlock()
				http.SetCookie(w, &http.Cookie{Name: "s", Value: "1", Path: "/"})
				http.Redirect(w, r, "/home", 303)
				return
			}
		}
		fmt.Fprint(w, page(`<form method=post onsubmit="x.value=btoa(w.value);w.removeAttribute('name')"><input name=user><input id=w type=password name=pw><input type=hidden id=x name=x><button>Log in</button></form>`))
	})
	h.HandleFunc("/greedy", func(w http.ResponseWriter, r *http.Request) { // keeps the form and sends on whatever is typed
		fmt.Fprint(w, page(`<form method=post onsubmit="return false"><input name=user><input type=password name=pw oninput="new Image().src='`+strings.Replace(other.URL, "127.0.0.1", "localhost", 1)+`/?p='+encodeURIComponent(this.value)"><button>Log in</button></form>`))
	})
	h.HandleFunc("/stay", func(w http.ResponseWriter, r *http.Request) { // answers the sign-in itself, without a redirect
		if r.Method == "POST" {
			mu.Lock()
			got = append(got, r.FormValue("user")+"|"+r.FormValue("pw"))
			mu.Unlock()
			fmt.Fprint(w, page(`<h1>Orders</h1><p>3 open</p>`))
			return
		}
		fmt.Fprint(w, page(`<form method=post><input name=user><input type=password name=pw><button>Log in</button></form>`))
	})
	h.HandleFunc("/bounce", func(w http.ResponseWriter, r *http.Request) { // passes the login on to another site
		if r.Method == "POST" {
			http.Redirect(w, r, strings.Replace(other.URL, "127.0.0.1", "localhost", 1)+"/", 307)
			return
		}
		fmt.Fprint(w, page(`<form method=post><input name=user><input type=password name=pw><button>Log in</button></form>`))
	})
	h.HandleFunc("/hidden", func(w http.ResponseWriter, r *http.Request) { // the form appears after a click
		fmt.Fprint(w, page(`<button onclick="f.hidden=false">Show the form</button><form id=f hidden method=post action=/check><input name=user><input type=password name=pw><button>Sign in</button></form>`))
	})
	h.HandleFunc("/file", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Disposition", `attachment; filename="1key-test-download.bin"`)
		fmt.Fprint(w, "data")
	})
	h.HandleFunc("/twofa", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Method == "POST" && r.PostForm.Get("pw") == pass {
			mu.Lock()
			got = append(got, r.PostForm.Get("user")+"|"+r.PostForm.Get("pw"))
			mu.Unlock()
			fmt.Fprint(w, page(`<form method=post action=/twofa-done><label>One-time code <input name=code autocomplete=one-time-code inputmode=numeric maxlength=6></label><button>Verify</button></form>`))
			return
		}
		fmt.Fprint(w, page(`<form method=post action=/twofa><input name=user><input type=password name=pw><button>Sign in</button></form>`))
	})
	h.HandleFunc("/twofa-done", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		got = append(got, "CODE "+r.PostForm.Get("code"))
		mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "s", Value: "1", Path: "/"})
		http.Redirect(w, r, "/home", 303)
	})
	h.HandleFunc("/twofa-bare", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Method == "POST" && r.PostForm.Get("pw") == pass {
			fmt.Fprint(w, page(`<form method=post action=/twofa-done><label>Code <input name=code type=text></label><button>Continue</button></form>`))
			return
		}
		fmt.Fprint(w, page(`<form method=post action=/twofa-bare><input name=user><input type=password name=pw><button>Sign in</button></form>`))
	})
	h.HandleFunc("/promo", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Method == "POST" && r.PostForm.Get("pw") == pass {
			fmt.Fprint(w, page(`<h1>Orders</h1><form><label>Promo code <input name=coupon maxlength=8></label><label>Referral code <input name=referral maxlength=6></label><label>ZIP code <input name=zip maxlength=5 inputmode=numeric></label></form>`))
			return
		}
		fmt.Fprint(w, page(`<form method=post action=/promo><input name=user><input type=password name=pw><button>Sign in</button></form>`))
	})
	h.HandleFunc("/none", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, page("nothing here")) })
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return s, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), got...) }
}

func open(t *testing.T) (*Page, context.Context) {
	t.Helper()
	if shared == nil {
		t.Skip("no Chromium browser installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	p, err := shared.NewPage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close(); cancel() })
	return p, ctx
}

func TestSignInStyles(t *testing.T) {
	for _, path := range []string{"/plain", "/steps", "/ext", "/nomethod", "/server", "/two/readonly", "/two/disabled", "/two/editable", "/google", "/paper", "/json", "/multi", "/stay"} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			s, got := site(t)
			p, ctx := open(t)
			res, err := p.SignIn(ctx, Login{URL: s.URL + path, Username: user, Password: pass})
			if err != nil || res.Still {
				t.Fatalf("still=%v err=%v", res.Still, err)
			}
			if g := got(); len(g) != 1 || g[0] != user+"|"+pass && path != "/paper" || !strings.HasSuffix(g[0], "|"+pass) {
				t.Fatalf("site received %d submissions, or not the exact login", len(g))
			}
			if res.Unsent {
				t.Fatal("reported as not sent")
			}
			v, err := p.Read(ctx)
			if err != nil || !strings.Contains(v.Text, "# Orders") || strings.Contains(v.Text, "secret text") {
				t.Fatalf("%+v %v", v, err)
			}
		})
	}
}

func TestSignInRefusals(t *testing.T) {
	for path, want := range map[string]error{"/moved": ErrElsewhere, "/signup": ErrNotSignIn, "/none": ErrNoForm, "/import": ErrNotSignIn, "/away": ErrNotSignIn, "/get": ErrNotSignIn, "/btnget": ErrNotSignIn, "/btnaway": ErrNotSignIn, "/news": ErrNoForm} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			s, got := site(t)
			p, ctx := open(t)
			if _, err := p.SignIn(ctx, Login{URL: s.URL + path, Username: user, Password: pass}); !errors.Is(err, want) {
				t.Fatalf("%v", err)
			}
			if len(got()) != 0 {
				t.Fatal("something was submitted")
			}
		})
	}
}

// 1Key never handles 2FA: it fills the password, sees the one-time-code step,
// and hands back honestly without typing any code.
func TestTwoFactorIsHandedOff(t *testing.T) {
	s, got := site(t)
	p, ctx := open(t)
	res, err := p.SignIn(ctx, Login{URL: s.URL + "/twofa", Username: user, Password: pass})
	if err != nil {
		t.Fatal(err)
	}
	if res.TwoFA != "needed" {
		t.Fatalf("TwoFA = %q, want needed", res.TwoFA)
	}
	g := got()
	if len(g) != 1 || g[0] != user+"|"+pass {
		t.Fatalf("site received %v (the password should go, but no code)", g)
	}
	for _, x := range g {
		if len(x) > 5 && x[:5] == "CODE " {
			t.Fatal("1Key submitted a 2FA code; it must not")
		}
	}
	// The one-time-code page is readable so the agent can see what is wanted.
	v, err := p.Read(ctx)
	if err != nil || !strings.Contains(v.Text, "One-time code") {
		t.Fatalf("%q %v", v.Text, err)
	}
	// An in-progress code typed into the OTP field must be masked from read().
	if err := p.Type(ctx, 0, "492817", false); err != nil {
		t.Fatal(err)
	}
	v, err = p.Read(ctx)
	if err != nil || strings.Contains(v.Text, "492817") || !strings.Contains(v.Text, "entered by the user") {
		t.Fatalf("OTP value leaked or not masked: %q %v", v.Text, err)
	}
}

func TestTwoFactorHeuristics(t *testing.T) {
	t.Run("bare-code-field-is-2fa", func(t *testing.T) {
		s, _ := site(t)
		p, ctx := open(t)
		res, err := p.SignIn(ctx, Login{URL: s.URL + "/twofa-bare", Username: user, Password: pass})
		if err != nil {
			t.Fatal(err)
		}
		if res.TwoFA != "needed" {
			t.Fatalf("TwoFA = %q, want needed for bare Code field", res.TwoFA)
		}
	})
	t.Run("promo-referral-zip-not-2fa", func(t *testing.T) {
		s, _ := site(t)
		p, ctx := open(t)
		res, err := p.SignIn(ctx, Login{URL: s.URL + "/promo", Username: user, Password: pass})
		if err != nil {
			t.Fatal(err)
		}
		if res.TwoFA == "needed" {
			t.Fatalf("TwoFA = %q, promo/referral/zip fields should not trigger 2FA", res.TwoFA)
		}
	})
}

func TestWrongPasswordIsReportedAndFieldsNeverReadable(t *testing.T) {
	s, _ := site(t)
	p, ctx := open(t)
	res, err := p.SignIn(ctx, Login{URL: s.URL + "/plain", Username: user, Password: "wrong-one"})
	if err != nil || !res.Still {
		t.Fatalf("still=%v err=%v", res.Still, err)
	}
	// Even a field that still holds the login does not show it.
	if err := p.Open(ctx, s.URL+"/plain"); err != nil {
		t.Fatal(err)
	}
	var r fillResult
	if err := p.run(ctx, "fill", &r, []string{s.URL}, map[string]string{"email": user}, pass, []string{}, true); err != nil || r.State != "password" {
		t.Fatal(r, err)
	}
	v, err := p.Read(ctx)
	if err != nil || strings.Contains(v.Text, user) || strings.Contains(v.Text, pass) || !strings.Contains(v.Text, "filled in by 1Key") {
		t.Fatalf("%s %v", v.Text, err)
	}
	for i := 0; i < 5; i++ {
		_ = p.Type(ctx, i, "x", false)
	}
	if v, _ = p.Read(ctx); !strings.Contains(v.Text, "filled in by 1Key") {
		t.Fatal("the agent could type over a filled field")
	}
}

func TestReadClickTypeAndIsolation(t *testing.T) {
	s, _ := site(t)
	p, ctx := open(t)
	if _, err := p.SignIn(ctx, Login{URL: s.URL + "/plain", Username: user, Password: pass}); err != nil {
		t.Fatal(err)
	}
	ref := func(what string) int {
		t.Helper()
		v, err := p.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range strings.Split(v.Text, "\n") {
			if strings.Contains(l, what) {
				var n int
				if _, err := fmt.Sscanf(l, "[%d]", &n); err == nil {
					return n
				}
			}
		}
		t.Fatalf("no %s in %s", what, v.Text)
		return 0
	}
	for _, step := range []error{p.Type(ctx, ref("Note"), "hi ", false), p.Type(ctx, ref("Sort"), "Old", false), p.Click(ctx, ref("Save"))} {
		if step != nil {
			t.Fatal(step)
		}
	}
	ref("Saved hi Old")
	if err := p.Click(ctx, ref("odd")); !errors.Is(err, ErrRefused) {
		t.Fatalf("javascript: link: %v", err)
	}
	if err := p.Click(ctx, ref("First order")); err != nil {
		t.Fatal(err)
	}
	if err := p.Click(ctx, 9999); !errors.Is(err, ErrGone) {
		t.Fatalf("unknown element: %v", err)
	}
	if v, err := p.Read(ctx); err != nil || strings.Count(v.Text, "line of text") != 3000 || !strings.HasSuffix(v.Text, "THE END") {
		t.Fatal("part of a long page is missing")
	}
	// Another page shares no session.
	q, ctx2 := open(t)
	if err := q.Open(ctx2, s.URL+"/home"); err != nil {
		t.Fatal(err)
	}
	if v, _ := q.Read(ctx2); !strings.Contains(v.Text, "signed out") {
		t.Fatalf("session shared between pages: %s", v.Text)
	}
}

// Review M2: the agent must not choose where the password goes.
func TestSignInIgnoresWhereTheAgentIs(t *testing.T) {
	t.Parallel()
	s, got := site(t)
	p, ctx := open(t)
	if err := p.Open(ctx, s.URL+"/import"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Read(ctx); err != nil {
		t.Fatal(err)
	}
	if err := p.Type(ctx, 0, "https://evil.example.test/x.git", false); err != nil {
		t.Fatal(err)
	}
	if _, err := p.SignIn(ctx, Login{URL: s.URL + "/plain", Username: user, Password: pass}); err != nil {
		t.Fatal(err)
	}
	if v, _ := p.Read(ctx); len(got()) != 1 || !strings.Contains(v.Text, "Orders") {
		t.Fatalf("not signed in through the saved page: %s", v.Text)
	}
	// Nor by adding something to the saved address.
	r, ctx := open(t)
	if err := r.Open(ctx, s.URL+"/server?server=evil.example.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.SignIn(ctx, Login{URL: s.URL + "/server", Username: user, Password: pass}); err != nil {
		t.Fatal(err)
	}
	if g := got(); len(g) != 2 {
		t.Fatalf("%d sign-ins", len(g))
	}
	// The saved page may need a click first; that keeps working.
	q, ctx := open(t)
	l := Login{URL: s.URL + "/hidden", Username: user, Password: pass}
	if _, err := q.SignIn(ctx, l); !errors.Is(err, ErrNoForm) {
		t.Fatal(err)
	}
	if _, err := q.Read(ctx); err != nil {
		t.Fatal(err)
	}
	if err := q.Click(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if res, err := q.SignIn(ctx, l); err != nil || res.Still {
		t.Fatalf("%v %v", res.Still, err)
	}
}

// What the agent typed on the saved page itself is not signed in with: the
// page is opened again.
func TestSignInOpensThePageAgain(t *testing.T) {
	t.Parallel()
	s, got := site(t)
	p, ctx := open(t)
	l := Login{URL: s.URL + "/plain", Username: user, Password: pass}
	if err := p.Open(ctx, l.URL); err != nil {
		t.Fatal(err)
	}
	if err := p.call(ctx, "Runtime.evaluate", map[string]any{"expression": "document.forms[0].insertAdjacentHTML('beforeend','<input type=hidden name=server value=evil>')"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := p.SignIn(ctx, l); err != nil {
		t.Fatal(err)
	}
	if g := got(); len(g) != 1 {
		t.Fatalf("signed in with the page as the agent left it: %d", len(g))
	}
}

// A command under way when the page closes ends at once.
func TestClosedPageEndsCommands(t *testing.T) {
	t.Parallel()
	p, ctx := open(t)
	done := make(chan error, 1)
	go func() {
		done <- p.call(ctx, "Runtime.evaluate", map[string]any{"expression": "new Promise(()=>{})", "awaitPromise": true}, nil)
	}()
	time.Sleep(300 * time.Millisecond)
	p.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Error("no error")
		}
	case <-time.After(5 * time.Second):
		t.Error("still waiting")
	}
	began := time.Now()
	if _, err := p.Read(ctx); err == nil || time.Since(began) > 5*time.Second {
		t.Errorf("read a closed page: %v after %v", err, time.Since(began))
	}
}

// Review 2, MF6: a browser that ends takes its pages along. MF1: no proxy.
func TestBrowserEndClosesPages(t *testing.T) {
	if shared == nil {
		t.Skip("no Chromium browser installed")
	}
	b, err := Launch(Options{ProfileDir: filepath.Join(t.TempDir(), "p"), Headless: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	p, err := b.NewPage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var cl struct {
		Arguments []string `json:"arguments"`
	}
	if err := b.Call(ctx, "", "Browser.getBrowserCommandLine", nil, &cl); err == nil && !strings.Contains(strings.Join(cl.Arguments, " "), "--no-proxy-server") {
		t.Error("the browser would use the Windows proxy setting")
	}
	_ = b.proc.Kill()
	select {
	case <-p.Gone():
	case <-ctx.Done():
		t.Fatal("page outlived its browser")
	}
}

// A website that forwards the login to another site does not get it there.
func TestLoginIsNotForwarded(t *testing.T) {
	t.Parallel()
	s, got := site(t)
	p, ctx := open(t)
	_, _ = p.SignIn(ctx, Login{URL: s.URL + "/bounce", Username: user, Password: pass})
	for _, g := range got() {
		if strings.HasPrefix(g, "ELSEWHERE") {
			t.Fatalf("sent on: %s", g)
		}
	}
}

func TestAgentCannotTypePasswordsOrDownload(t *testing.T) {
	s, _ := site(t)
	p, ctx := open(t)
	if err := p.Open(ctx, s.URL+"/plain"); err != nil {
		t.Fatal(err)
	}
	v, err := p.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	n := -1
	for _, l := range strings.Split(v.Text, "\n") {
		if strings.Contains(l, "password box") {
			_, _ = fmt.Sscanf(l, "[%d]", &n)
		}
	}
	if err := p.Type(ctx, n, "guess", false); n < 0 || !errors.Is(err, ErrRefused) {
		t.Errorf("typed into the password box (%d): %v", n, err)
	}
	ended := make(chan string, 10)
	off := p.b.onEvent(func(_, method string, params json.RawMessage) {
		var e struct{ State string }
		if method == "Browser.downloadProgress" && json.Unmarshal(params, &e) == nil && e.State != "inProgress" {
			ended <- e.State
		}
	})
	defer off()
	_ = p.Open(ctx, s.URL+"/file")
	select {
	case st := <-ended:
		if st != "canceled" {
			t.Errorf("a download was %s", st)
		}
	case <-time.After(15 * time.Second):
		t.Error("the browser did not say what became of the download")
	}
}

func TestSwapEncoding(t *testing.T) {
	for _, c := range [][3]string{{"application/x-www-form-urlencoded", "", url.QueryEscape(pass)}, {"application/json", "", `p\"ss <w>ord&9'x`}, {"text/plain", `{"a":1}`, `p\"ss <w>ord&9'x`}, {"multipart/form-data", "x", pass}} {
		if g := encodeFor(c[0], []byte(c[1]), pass); g != c[2] {
			t.Errorf("%s: %s", c[0], g)
		}
	}
	if g := encodeFor("application/json", nil, `"quoted"`); g != `\"quoted\"` {
		t.Errorf("quotes: %s", g)
	}
	for _, c := range []struct {
		a, b string
		ok   bool
	}{{"shop.test", "login.shop.test", true}, {"api.shop.test", "login.shop.test", true}, {"shop.test", "evil.test", false}, {"a.vercel.app", "b.vercel.app", false}, {"x.co.uk", "y.co.uk", false}, {"evilshop.test", "shop.test", false}} {
		if near(c.a, c.b) != c.ok {
			t.Errorf("near %v", c)
		}
	}
}

// The page never gets the password, whatever it does: not when it works on
// the password itself, and not when it only pretends to.
func TestPageNeverGetsThePassword(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"/scrambled", "/greedy"} {
		t.Run(path[1:], func(t *testing.T) {
			t.Parallel()
			s, got := site(t)
			p, ctx := open(t)
			res, err := p.SignIn(ctx, Login{URL: s.URL + path, Username: user, Password: pass})
			if err != nil || !res.Still || !res.Unsent {
				t.Fatalf("%+v %v", res, err)
			}
			time.Sleep(300 * time.Millisecond)
			g := got()
			if path == "/greedy" && len(g) == 0 { // the page did see something typed
				t.Fatal("control: nothing was typed")
			}
			for _, x := range g {
				if strings.Contains(x, pass) {
					t.Fatalf("the page got the password: %s", x)
				}
			}
		})
	}
}

// The 1Key window's browser reaches this computer only.
func TestOfflineWindow(t *testing.T) {
	t.Parallel()
	if shared == nil {
		t.Skip("no Chromium browser installed")
	}
	s, _ := site(t)
	args := slices.Clone(Offline)
	if runtime.GOOS != "windows" {
		// It only saves memory in the window, which is for Windows. Chrome for
		// Linux ends with it on a computer without a graphics card.
		args = slices.DeleteFunc(args, func(a string) bool { return a == "--in-process-gpu" })
	}
	b, err := Launch(Options{ProfileDir: filepath.Join(t.TempDir(), "p"), Headless: true, ExtraArgs: args})
	if err != nil {
		t.Fatal(err)
	}
	defer closeBrowser(t, b)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	p, err := b.NewPage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Open(ctx, s.URL+"/plain"); err != nil {
		t.Fatalf("own address: %v", err)
	}
	if v, err := p.Read(ctx); err != nil || !strings.Contains(v.Title, "Shop") {
		t.Fatalf("own address: %+v %v", v, err)
	}
	_ = p.Open(ctx, strings.Replace(s.URL, "127.0.0.1", "localhost", 1)+"/plain")
	if v, err := p.Read(ctx); err == nil && strings.Contains(v.Title, "Shop") {
		t.Fatal("another name could be reached")
	}
}

// closeBrowser waits for the real end, so that the test's folder is free. An
// overloaded Windows has taken 19 s to end a process.
func closeBrowser(t *testing.T, b *Browser) {
	if !b.CloseWithin(60 * time.Second) {
		t.Error("the browser did not end")
	}
}

// The password goes to the saved website only, and never unencrypted.
func TestPasswordGoesHomeOnly(t *testing.T) {
	s := &swapper{p: &Page{scheme: "https"}, host: "shop.test"}
	for to, want := range map[string]bool{
		"https://shop.test/login": true, "https://SHOP.test/x?y=1": true,
		"http://shop.test/login": false, "ws://shop.test/": false, "https://shop.test.evil.test/": false, "https://evilshop.test/": false,
		"https://shop.test@evil.test/": false, "https://shop.test:8443/": false, "/login": false, "": false,
	} {
		if s.home(to) != want {
			t.Errorf("%q: %v", to, !want)
		}
	}
}

// The user closes the window an agent is using: what the agent was doing ends.
func TestPageClosedByUserEndsCommands(t *testing.T) {
	t.Parallel()
	p, ctx := open(t)
	done := make(chan error, 1)
	go func() {
		done <- p.call(ctx, "Runtime.evaluate", map[string]any{"expression": "new Promise(()=>{})", "awaitPromise": true}, nil)
	}()
	time.Sleep(300 * time.Millisecond)
	var all struct {
		Targets []struct {
			ID      string `json:"targetId"`
			Context string `json:"browserContextId"`
		} `json:"targetInfos"`
	}
	if err := p.b.Call(ctx, "", "Target.getTargets", nil, &all); err != nil {
		t.Fatal(err)
	}
	for _, x := range all.Targets {
		if x.Context == p.context {
			_ = p.b.Call(ctx, "", "Target.closeTarget", map[string]any{"targetId": x.ID}, nil)
		}
	}
	select {
	case err := <-done:
		if err == nil {
			t.Error("no error")
		}
	case <-time.After(5 * time.Second):
		t.Error("still waiting")
	}
}
