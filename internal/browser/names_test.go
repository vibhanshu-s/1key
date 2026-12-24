package browser

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestOrigins(t *testing.T) {
	for in, want := range map[string]string{
		"https://www.shop.test/login":    "https://www.shop.test https://shop.test",
		"https://shop.test/login":        "https://shop.test https://www.shop.test",
		"https://WWW.Shop.test:443/":     "https://www.shop.test https://shop.test",
		"https://www.ab.de/":             "https://www.ab.de https://ab.de",
		"https://login.shop.test/":       "https://login.shop.test https://www.login.shop.test",
		"https://github.io/":             "https://github.io",
		"https://www.github.io/":         "https://www.github.io",
		"https://someone.vercel.app/":    "https://someone.vercel.app",
		"https://www.test/":              "https://www.test",
		"http://localhost:8080/x":        "http://localhost:8080",
		"https://www.shop.test.evil.io/": "https://www.shop.test.evil.io https://shop.test.evil.io",
	} {
		u, err := url.Parse(in)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(origins(u), " "); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

// Websites move people between www.shop.test and shop.test. That is no reason
// to refuse a sign-in; any other name still is.
func TestSignInWithAndWithoutWWW(t *testing.T) {
	if Find() == "" {
		t.Skip("no Chromium browser installed")
	}
	var mu sync.Mutex
	got := map[string]string{}
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/home" { // the form appears only after a click
			fmt.Fprint(w, `<!doctype html><input placeholder=Search><button onclick="f.hidden=false">Sign in with a form</button><div id=f hidden><form method=post action=/login><input name=user><input type=password name=pw><button>Sign in</button></form></div>`)
			return
		}
		if r.Method == "POST" {
			mu.Lock()
			got[r.Host] = r.FormValue("user") + "|" + r.FormValue("pw")
			mu.Unlock()
			fmt.Fprint(w, "<h1>Orders</h1>")
			return
		}
		if to := r.URL.Query().Get("to"); to != "" {
			http.Redirect(w, r, "https://"+to+"/login", 302)
			return
		}
		fmt.Fprint(w, `<!doctype html><form method=post><input name=user><input type=password name=pw><button>Sign in</button></form>`)
	}))
	defer s.Close()
	b, err := Launch(Options{ProfileDir: filepath.Join(t.TempDir(), "p"), Headless: true, ExtraArgs: []string{"--host-resolver-rules=MAP * " + s.Listener.Addr().String(), "--ignore-certificate-errors"}})
	if err != nil {
		t.Fatal(err)
	}
	defer closeBrowser(t, b)
	t.Run("the page is kept after a click", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		p, err := b.NewPage(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		// The site has led from www.shop.test to shop.test.
		l := Login{URL: "https://www.shop.test/home", Username: user, Password: pass}
		if err := p.open(ctx, "https://shop.test/home"); err != nil {
			t.Fatal(err)
		}
		v, err := p.Read(ctx)
		if err != nil || !strings.Contains(v.Text, `[1] button "Sign in with a form"`) {
			t.Fatal(v.Text, err)
		}
		if err := p.Click(ctx, 1); err != nil {
			t.Fatal(err)
		}
		if res, err := p.SignIn(ctx, l); err != nil || res.Still {
			t.Fatalf("%+v %v", res, err)
		}
		mu.Lock()
		defer mu.Unlock()
		if got["shop.test"] != user+"|"+pass {
			t.Fatal("not signed in")
		}
		clear(got)
	})
	for _, c := range []struct {
		from, to string
		ok       bool
	}{
		{"www.shop.test", "shop.test", true},
		{"store.test", "www.store.test", true},
		{"www.shop.test", "shop.test.evil.test", false},
		{"www.shop.test", "www-shop.test", false},
		{"www.shop.test", "login.shop.test", false},
		{"www.shop.test", "wwwshop.test", false},
	} {
		t.Run(c.from+" to "+c.to, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
			defer cancel()
			p, err := b.NewPage(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			res, err := p.SignIn(ctx, Login{URL: "https://" + c.from + "/login?to=" + c.to, Username: user, Password: pass})
			mu.Lock()
			defer mu.Unlock()
			if c.ok && (err != nil || res.Still || got[c.to] != user+"|"+pass) {
				t.Fatalf("%+v %v", res, err)
			}
			if !c.ok && (!errors.Is(err, ErrElsewhere) || res.At != "https://"+c.to || got[c.to] != "") {
				t.Fatalf("%+v %v, received: %v", res, err, got[c.to] != "")
			}
		})
	}
}

// Links people save often lead to a page that shows the form only after "Sign
// in" is pressed. 1Key presses it, but nothing that leads somewhere else.
func TestSignInPressesSignIn(t *testing.T) {
	const form = `<form method=post action=/in><input name=user><input type=password name=pw><button>Sign in</button></form>`
	var mu sync.Mutex
	var got []string
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := map[string]string{
			"/dialog":  `<input placeholder=Search><a href=/register>Register</a><button onclick="f.hidden=false">Sign in</button><div id=f hidden>` + form + `</div>`,
			"/link":    `<a href=/form target=_blank>Log in</a>`,
			"/form":    form,
			"/away":    `<a href="https://evil.example.test/">Sign in</a>`,
			"/script":  `<a href="javascript:f.hidden=false">Sign in</a><div id=f hidden>` + form + `</div>`,
			"/inform":  `<form method=post action=/in><input name=q><button>Sign in</button></form>`,
			"/another": `<button onclick="f.hidden=false">Sign up</button><div id=f hidden>` + form + `</div>`,
		}[r.URL.Path]
		if r.Method == "POST" {
			mu.Lock()
			got = append(got, r.FormValue("user")+"|"+r.FormValue("pw"))
			mu.Unlock()
			body = "<h1>Orders</h1>"
		}
		fmt.Fprint(w, "<!doctype html>"+body)
	})
	for path, want := range map[string]error{"/dialog": nil, "/link": nil, "/away": ErrNoForm, "/script": ErrNoForm, "/inform": ErrNoForm, "/another": ErrNoForm} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			s := httptest.NewServer(h)
			t.Cleanup(s.Close)
			p, ctx := open(t)
			name := user + path
			res, err := p.SignIn(ctx, Login{URL: s.URL + path, Username: name, Password: pass})
			if !errors.Is(err, want) || res.Still {
				t.Fatalf("%+v %v", res, err)
			}
			mu.Lock()
			defer mu.Unlock()
			n := 0
			for _, g := range got {
				if g == name+"|"+pass {
					n++
				}
			}
			if (n == 1) != (want == nil) || n > 1 {
				t.Fatalf("%d sign-ins", n)
			}
			if path == "/inform" {
				for _, g := range got {
					if g == "|" {
						t.Fatal("a form was sent")
					}
				}
			}
		})
	}
}

// The form can be there before the scripts it needs, and the login can go out
// some time after the button was pressed. Both happen with reCAPTCHA.
func TestSignInWaitsForTheWebsite(t *testing.T) {
	var mu sync.Mutex
	var got []string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "POST":
			mu.Lock()
			got = append(got, r.FormValue("user")+"|"+r.FormValue("pw"))
			mu.Unlock()
			time.Sleep(1500 * time.Millisecond) // a slow answer
		case r.URL.Path == "/check.js":
			time.Sleep(1500 * time.Millisecond)
			w.Header().Set("Content-Type", "text/javascript")
			fmt.Fprint(w, `const c=document.createElement("script");c.src="/more.js";document.head.append(c)`)
		case r.URL.Path == "/more.js":
			time.Sleep(time.Second)
			w.Header().Set("Content-Type", "text/javascript")
			fmt.Fprint(w, `window.check=()=>new Promise(r=>setTimeout(r,2500))`)
		default:
			fmt.Fprint(w, `<!doctype html><button id=b>Sign in</button><p id=m></p><div id=f hidden><input id=u name=user><input id=p type=password><button id=g>Sign In</button></div><script>
				b.onclick=()=>{f.hidden=false;setTimeout(()=>{const c=document.createElement("script");c.src="/check.js";document.head.append(c)},200)};
				g.onclick=async()=>{if(!window.check){m.innerText="check failed to load";return}
				const d=new URLSearchParams({user:u.value,pw:p.value});await check();await fetch("/in",{method:"POST",body:d});document.body.innerHTML="<h1>Orders</h1>"}</script>`)
		}
	}))
	t.Cleanup(s.Close)
	p, ctx := open(t)
	res, err := p.SignIn(ctx, Login{URL: s.URL, Username: user, Password: pass})
	v, _ := p.Read(ctx)
	if err != nil || res.Still || res.Unsent || !strings.Contains(v.Text, "Orders") {
		t.Fatalf("%+v %v %s", res, err, v.Text)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0] != user+"|"+pass {
		t.Fatalf("%d sign-ins, or not the login", len(got))
	}
}

// A site gets the email address or the username, whichever it asks for.
func TestSignInWithEmailOrUsername(t *testing.T) {
	const nick = "shop_owner"
	form := func(field string) string {
		return `<form method=post>` + field + `<input type=password name=pw><button>Sign in</button></form>`
	}
	step := func(n int, inner string) string {
		return fmt.Sprintf(`<form method=post action="?step=%d">%s<button>Next</button></form>`, n, inner)
	}
	both, onlyMail, onlyNick := Login{Email: user, Username: nick}, Login{Email: user}, Login{Username: nick}
	for name, c := range map[string]struct {
		steps []string
		l     Login
		want  string // everything the site was sent
		lacks string
		err   error
	}{
		"asks for an email":          {[]string{form(`<label>Email <input name=a></label>`)}, both, user, "", nil},
		"email field":                {[]string{form(`<input type=email name=a>`)}, both, user, "", nil},
		"asks for a username":        {[]string{form(`<label>Username <input name=a></label>`)}, both, nick, "", nil},
		"placeholder":                {[]string{form(`<input name=a placeholder="Your user name">`)}, both, nick, "", nil},
		"labelled by":                {[]string{form(`<b id=l>Username</b><input name=a aria-labelledby=l>`)}, both, nick, "", nil},
		"takes either":               {[]string{form(`<input name=a placeholder="Username or E-mail">`)}, both, user, "", nil},
		"says nothing, named user":   {[]string{form(`<input name=a id=username>`)}, both, nick, "", nil},
		"says nothing at all":        {[]string{form(`<input name=a>`)}, both, user, "", nil},
		"one after the other":        {[]string{step(1, `<label>Phone, email or username <input name=a></label>`), step(2, `<label>Enter your phone number or username <input name=b autocomplete=on></label>`), form("")}, both, user + "," + nick, "", nil},
		"one after the other, mixed": {[]string{step(1, `<label>Username <input name=a></label>`), step(2, `<label>Email <input name=b></label>`), form("")}, both, nick + "," + user, "", nil},
		"a code sent by email":       {[]string{step(1, `<label>Username <input name=a></label>`), form(`<label>Code we sent to your email <input name=b></label>`)}, both, nick, "", nil},
		"only the email is saved":    {[]string{form(`<label>Username <input name=a></label>`)}, onlyMail, user, "username", nil},
		"only the username is saved": {[]string{form(`<label>Email <input name=a></label>`)}, onlyNick, nick, "email", nil},
		"cannot do without email":    {[]string{form(`<input type=email name=a>`)}, onlyNick, "", "", ErrNeedsEmail},
		"email first, none saved":    {[]string{step(1, `<input type=email name=a>`), form("")}, onlyNick, "", "", ErrNeedsEmail},
		"saved in the one old box":   {[]string{form(`<input type=email name=a>`)}, Login{Username: user}, user, "", nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var mu sync.Mutex
			var got []string
			password := false
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "POST" {
					mu.Lock()
					for _, f := range []string{"a", "b"} {
						if v := r.PostFormValue(f); v != "" {
							got = append(got, v)
						}
					}
					password = password || r.PostFormValue("pw") == pass
					done := password
					mu.Unlock()
					if done {
						fmt.Fprint(w, "<h1>Orders</h1>")
						return
					}
				}
				n := 0
				_, _ = fmt.Sscan(r.URL.Query().Get("step"), &n)
				fmt.Fprint(w, "<!doctype html>"+c.steps[n])
			}))
			t.Cleanup(s.Close)
			p, ctx := open(t)
			l := c.l
			l.URL, l.Password = s.URL, pass
			res, err := p.SignIn(ctx, l)
			mu.Lock()
			defer mu.Unlock()
			if !errors.Is(err, c.err) || res.Still || res.Lacks != c.lacks {
				t.Fatalf("%+v %v", res, err)
			}
			if g := strings.Join(got, ","); g != c.want || password != (c.err == nil) {
				t.Fatalf("the site got %q (password: %v), want %q", g, password, c.want)
			}
		})
	}
}
