package browser

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// Every kind of sign-in page seen in a look at 56 well-known websites
// (2026-12-23), rebuilt here without their names.
func TestSignInOnEveryKindOfPage(t *testing.T) {
	const (
		nick = "shop_owner"
		tel  = "+91 98765 43210"
		form = `<form method=post action=/in><input name=a><input type=password name=pw><button>Sign in</button></form>`
		pw   = `<form method=post action=/in><input type=password name=pw><button>Sign in</button></form>`
		js   = `function send(o){return fetch("/in",{method:"POST",body:new URLSearchParams(o)}).then(()=>{document.body.innerHTML="<h1>Orders</h1>"})}`
	)
	mail, both := Login{Email: user}, Login{Email: user, Username: nick}
	for name, c := range map[string]struct {
		page string
		next string // the page after a POST to /next
		l    Login
		want string // what the website got besides the password
		err  error
		look func(SignInResult) bool
	}{
		"button off until typed":           {page: `<form method=post action=/in><input name=a placeholder="Email or username" autocomplete=username><input type=password name=pw><button id=b disabled>Continue</button><button type=button>Continue with Google</button></form><script>document.forms[0].oninput=()=>setTimeout(()=>b.disabled=false,300)</script>`, l: mail, want: user},
		"button off until typed, in steps": {page: `<form method=post action=/next><input name=a placeholder="Email or username"><button id=b disabled>Continue</button></form><script>document.forms[0].oninput=()=>b.disabled=false</script>`, next: pw, l: mail, want: user},
		"button only marked as off":        {page: `<form method=post action=/next><input name=a placeholder=Email><button id=b aria-disabled=true onclick="return this.ariaDisabled!='true'">Next</button></form><script>document.forms[0].onkeyup=()=>b.ariaDisabled="false"</script>`, next: pw, l: mail, want: user},
		"button stays off":                 {page: `<form method=post action=/in><input name=a><input type=password name=pw><button disabled>Sign in</button></form>`, l: mail, look: func(r SignInResult) bool { return r.Still && r.Unsent }},
		"button outside the form":          {page: `<div><form id=f method=post action=/next><input name=account aria-label="Enter email or phone number"></form><div><button type=button onclick="f.submit()">Next</button></div></div>`, next: pw, l: mail},
		"button far from the field":        {page: `<header><button>Log in</button></header><div><section><input id=i name=identifier aria-label="Email or phone"></section><div><button>Forgot email?</button></div><div><button onclick="document.body.innerHTML='<input type=password id=p><button id=g>Next</button>';g.onclick=()=>send({pw:p.value})">Next</button></div></div>`, l: mail},
		"button named by another part":     {page: `<form method=post action=/next><input name=email inputmode=email><span><input type=submit aria-labelledby=x></span><span id=x>Continue</span></form>`, next: pw, l: mail},
		"button is an arrow":               {page: `<form method=post action=/next><input name=a placeholder=Username><button type=submit><svg width=9 height=9></svg></button></form>`, next: pw, l: both, want: nick},
		"button is a link":                 {page: `<form method=post action=/in><input name=a placeholder=Username><input type=password name=pw><a href="#" onclick="this.closest('form').submit()">Login</a></form>`, l: both, want: nick},
		"no button at all":                 {page: `<input id=a autocomplete=username><input id=p type=password onkeydown="if(event.key=='Enter')send({a:a.value,pw:this.value})">`, l: mail, want: user},
		"no button, in steps":              {page: `<form method=post action=/next><button type=button>Continue with phone</button><input name=a autocomplete="username webauthn"></form>`, next: pw, l: mail, want: user},
		"log in or sign up":                {page: `<form method=post action=/next><input name=a placeholder=Email><button>Log in / Sign up</button></form>`, next: pw, l: mail, want: user},
		"another language":                 {page: `<form method=post action=/next><input name=a placeholder="Correo electr&oacute;nico"><button>Siguiente</button></form>`, next: `<form method=post action=/in><input type=password name=pw><button>` + "\u30ed\u30b0\u30a4\u30f3" + `</button></form>`, l: mail, want: user},
		"hidden password box first":        {page: `<form method=post action=/next><input type=password name=x aria-hidden=true tabindex=-1><input type=email name=a><button>Continue with email</button></form>`, next: pw, l: mail, want: user},
		"password box out of sight":        {page: `<form method=post action=/next><input type=password name=x style="position:absolute;left:-9999px"><input name=a placeholder=Email><button>Next</button></form>`, next: pw, l: mail, want: user},
		"password box switched off":        {page: `<form method=post action=/next><input name=a placeholder=Email><div inert><input type=password name=x></div><button>Next</button></form>`, next: pw, l: mail, want: user},
		"label drawn over the box":         {page: `<style>label{position:absolute;top:0;left:0;width:200px;height:40px}input{opacity:0;width:200px;height:40px}form{position:relative}</style><form method=post action=/next><input id=i name=a><label for=i>Email</label><button>Continue</button></form>`, next: pw, l: mail, want: user},
		"new accounts on the same page":    {page: `<form method=post action=/in><input name=a><input type=password name=pw><input type=submit value=login></form><b>Create Account</b><form method=post action=/wrong><input name=a><input type=password name=pw><input type=submit value="create account"></form>`, l: mail, want: user},
		"a page for new accounts":          {page: `<form method=post action=/wrong><input name=a type=email><input type=password name=pw><button>Create account</button></form><p>Already registered? <a href=/form>Log in</a></p>`, l: mail, want: user},
		"with email, after a click":        {page: `<button>Continue with Google</button><button>Continue with phone number</button><button onclick="document.body.innerHTML=document.getElementById('t').innerHTML">Continue with email</button><template id=t>` + form + `</template>`, l: mail, want: user},
		"with email, in a form":            {page: `<form><button type=button>Sign in with Google</button><button onclick="location='/form';return false">Sign in with Email</button></form>`, l: mail, want: user},
		"two clicks away":                  {page: `<button onclick="this.remove();d.hidden=false">Sign in</button><div id=d hidden><button>Sign in with Apple</button><a href=/form><button>Sign in with email</button></a></div>`, l: mail, want: user},
		"already have an account":          {page: `<button>Get started</button><button onclick="location='/form'">I ALREADY HAVE AN ACCOUNT</button>`, l: mail, want: user},
		"code offered, password possible":  {page: `<form method=post action=/next><input type=email name=a><button>Continue</button></form>`, next: `<p>We sent a code to your email</p><form method=post action=/wrong><input name=code placeholder="Enter code"><button>Verify</button></form><a href=/forgot>Forgot password?</a><button onclick="location='/pw'">Sign in with password instead</button>`, l: mail, want: user},
		"only a code":                      {page: `<form method=post action=/next><input type=email name=a><button>Continue</button></form>`, next: `<h1>Check your email</h1><p>We sent you a sign-in link.</p>`, l: mail, want: user, err: ErrCode},
		"no password asked":                {page: `<form method=post action=/next><input type=email name=a><button>Continue</button></form>`, next: `<h1>Hello</h1>`, l: mail, want: user, err: ErrNoPassword},
		"phone number":                     {page: `<form method=post action=/in><input type=tel name=a><input type=password name=pw><button>Login</button></form>`, l: Login{Email: user, Username: tel}, want: tel},
		"email or phone, phone saved":      {page: `<form method=post action=/in><input name=a placeholder="Email or mobile number"><input type=password name=pw><button>Login</button></form>`, l: Login{Username: tel}, want: tel},
		"phone number, none saved":         {page: `<form method=post action=/in><label>Mobile number <input name=a></label><input type=password name=pw><button>Login</button></form>`, l: both, err: ErrNeedsPhone},
		"phone first, email possible":      {page: `<form method=post action=/wrong><input type=tel name=a><button>Continue</button></form><button onclick="location='/form'">Use email</button>`, l: mail, want: user},
		"customer number":                  {page: `<form method=post action=/in><input type=tel name=a placeholder="Customer ID"><input type=password name=pw><button>Login</button></form>`, l: Login{Email: user, Username: "40012345"}, want: "40012345"},
		"email and username at once":       {page: `<form method=post action=/in><input name=b required placeholder=Username><input name=a type=email><input type=password name=pw><button>Login</button></form>`, l: both, want: user + "," + nick},
		"one more box":                     {page: `<form method=post action=/in><input name=b required aria-label="Account ID"><input name=a placeholder=Username><input type=password name=pw><button>Login</button></form>`, l: mail, err: ErrNeedsMore, look: func(r SignInResult) bool { return r.Asks == "Account ID" }},
		"frame of the same website":        {page: `<iframe src=/form width=500 height=300></iframe>`, l: mail, want: user},
		"frame of another website":         {page: `<iframe src="http://localhost:1/signin" width=500 height=300></iframe>`, l: mail, err: ErrFramed, look: func(r SignInResult) bool { return r.At == "http://localhost:1" }},
		"checking for a person":            {page: `<title>Just a moment...</title><p>Verify you are human</p>`, l: mail, err: ErrHuman},
		"checking, then done":              {page: `<title>Just a moment...</title><script>setTimeout(()=>location="/form",3000)</script>`, l: mail, want: user},
		"newsletter without a form":        {page: `<header><button>Menu</button></header><footer><div><p>Newsletter</p><input type=email placeholder="Your email"><button>Subscribe</button></div><button onclick="send({a:'WRONG'})">Continue</button></footer>`, l: mail, err: ErrNoForm},
		"cookie notice":                    {page: `<div><button onclick="send({a:'WRONG'})">OK, got it</button></div><main><input id=a placeholder=Email></main><div><button onclick="document.body.innerHTML='<input type=password id=p><button id=g>Log in</button>';g.onclick=()=>send({pw:p.value})">Continue</button></div>`, l: mail},
		"next is a link":                   {page: `<form method=post action=/next><input name=a placeholder=Email><a href="#" onclick="this.closest('form').submit()">Next</a></form>`, next: pw, l: mail, want: user},
		"next is a plain box":              {page: `<h1>Sign in</h1><form method=post action=/next><input name=email placeholder=Email><div style="cursor:pointer" onclick="this.closest('form').submit()">Continue</div></form>`, next: pw, l: mail},
		"sign in is a plain box":           {page: `<input id=a placeholder=Username><input id=p type=password><div style="cursor:pointer" onclick="send({a:a.value,pw:p.value})"><span>Log in</span></div>`, l: both, want: nick},
		"a button with its own words":      {page: `<h1>Log in to your account</h1><form method=post action=/next><input name=a type=email><button>Let's go</button></form>`, next: pw, l: mail, want: user},
		"country code filled in":           {page: `<form method=post action=/in><input name=cc value="+91" size=4><input name=a placeholder="Mobile number or email"><input type=password name=pw><button>Login</button></form>`, l: mail, want: user},
		"search box with words in it":      {page: `<form action=/search><input name=q value="shoes"></form><div><input id=a placeholder=Email><input id=p type=password><button onclick="send({a:a.value,pw:p.value})">Log in</button></div>`, l: mail, want: user},
		"shown after a moment":             {page: `<div id=r></div><script>setTimeout(()=>r.innerHTML=document.getElementById("t").innerHTML,2500)</script><template id=t>` + form + `</template>`, l: mail, want: user},
		"in a shadow part":                 {page: `<div id=h></div><script>h.attachShadow({mode:"open"}).innerHTML='<input id=a placeholder=Email><input id=p type=password><button>Sign in</button>';const q=i=>h.shadowRoot.getElementById(i);h.shadowRoot.querySelector("button").onclick=()=>send({a:q("a").value,pw:q("p").value})</script>`, l: mail, want: user},
		"redrawn while typing":             {page: `<div id=r></div><script>const st={a:"",pw:""};function draw(){r.innerHTML='<form id=f><input name=a placeholder=Email><input name=pw type=password><button>Sign in</button></form>';f.a.value=st.a;f.pw.value=st.pw;f.oninput=e=>{st[e.target.name]=e.target.value};f.onsubmit=e=>{e.preventDefault();send(st)}}draw()</script>`, l: mail, want: user},
		"passkey first":                    {page: `<h1>Sign in</h1><button>Sign in with a passkey</button><button onclick="location='/form'">Use another method</button>`, l: mail, want: user},
		"choose how to go on":              {page: `<form method=post action=/next><input name=a type=email><button>Continue</button></form>`, next: `<h1>Choose how to sign in</h1><ul><li tabindex=0 role=button onclick="location='/wrong'">Get a code by email</li><li tabindex=0 role=button onclick="location='/pw'">Password</li></ul>`, l: mail, want: user},
		"tabs for email and phone":         {page: `<div role=tablist><button role=tab aria-selected=true>Phone</button><button role=tab aria-selected=false onclick="location='/form'">Email</button></div><form method=post action=/wrong><input type=tel name=a placeholder="Phone number"><button>Send code</button></form>`, l: mail, want: user},
		"my account":                       {page: `<header><a href=/form>My account</a></header><h1>Shop</h1>`, l: mail, want: user},
		// And what must be left alone.
		"email box beside a login link": {page: `<div><input type=email placeholder="Your email"></div><a href=/form>Log in</a>`, l: mail, want: user},
		"filled box in the login form":  {page: `<form method=post action=/in><input name=q value=elsewhere.example.test><input name=a placeholder=Email><input type=password name=pw><button>Sign in</button></form>`, l: mail, err: ErrNotSignIn},
		"only for new accounts":         {page: `<h1>Create your account</h1><form method=post action=/wrong><input type=email name=a><button>Let's go</button></form>`, l: mail, err: ErrNoForm},
		"a box for new accounts":        {page: `<form method=post action=/wrong><input name=a placeholder=Email><div style="cursor:pointer" onclick="this.closest('form').submit()">Create account</div></form>`, l: mail, err: ErrNoForm},
		"sign in behind a menu":         {page: `<button aria-label=Menu aria-expanded=false onclick="m.hidden=false">=</button><nav id=m hidden><a href=/form>Sign in</a></nav><h1>Shop</h1>`, l: mail, want: user},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var mu sync.Mutex
			var got []string
			password := false
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body := map[string]string{"/": c.page, "/next": c.next, "/form": form, "/pw": pw}[r.URL.Path]
				if r.Method == "POST" {
					mu.Lock()
					for _, f := range []string{"a", "b"} {
						if v := r.PostFormValue(f); v != "" {
							got = append(got, v)
						}
					}
					password = password || r.PostFormValue("pw") == pass
					if r.PostFormValue("code")+r.PostFormValue("x") != "" || r.URL.Path == "/wrong" {
						got = append(got, "WRONG")
					}
					mu.Unlock()
					if r.URL.Path == "/in" {
						body = "<h1>Orders</h1>"
					}
				}
				fmt.Fprint(w, "<!doctype html><script>"+js+"</script>"+body)
			}))
			t.Cleanup(s.Close)
			p, ctx := open(t)
			l := c.l
			l.URL, l.Password = s.URL+"/", pass
			res, err := p.SignIn(ctx, l)
			if !errors.Is(err, c.err) || c.look != nil && !c.look(res) || c.look == nil && res.Still {
				t.Fatalf("%+v %v", res, err)
			}
			time.Sleep(200 * time.Millisecond)
			mu.Lock()
			defer mu.Unlock()
			signedIn := c.err == nil && !res.Still
			if g := strings.Join(got, ","); g != c.want || password != signedIn {
				t.Fatalf("the site got %q (password: %v), want %q", g, password, c.want)
			}
			if v, err := p.Read(ctx); signedIn && (err != nil || !strings.Contains(v.Text, "Orders")) && !strings.Contains(name, "frame") {
				t.Fatalf("%q %v", v.Text, err)
			}
		})
	}
}

// Some websites sign people in at another address. 1Key types there only once
// the user has allowed that very address, and says what it found.
func TestSignInAtAnotherAddress(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	got := map[string]string{}
	var other, third string
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			mu.Lock()
			got[r.Host+r.URL.Path] = r.FormValue("a") + "|" + r.FormValue("pw")
			mu.Unlock()
			http.Redirect(w, r, "http://"+r.URL.Query().Get("home")+"/home", 303)
			return
		}
		const form = `<!doctype html><form method=post action="/in?home=%s"><input name=a><input type=password name=pw><button>Sign in</button></form>`
		switch r.URL.Path {
		case "/login":
			http.Redirect(w, r, other+"/id?home="+r.Host, 302)
		case "/id", "/plain":
			fmt.Fprintf(w, form, r.URL.Query().Get("home"))
		case "/empty":
			http.Redirect(w, r, other+"/home", 302)
		case "/through": // passing through another address, and back
			fmt.Fprintf(w, `<!doctype html><script>location="%s/back?home=%s"</script>`, other, r.Host)
		case "/back":
			fmt.Fprintf(w, `<!doctype html><script>setTimeout(()=>location="http://%s/plain?home=%[1]s",900)</script>`, r.URL.Query().Get("home"))
		case "/leak": // the allowed address hands the login on
			http.Redirect(w, r, other+"/pass", 302)
		case "/pass":
			fmt.Fprintf(w, `<!doctype html><form><input name=a><input type=password name=pw><button>Sign in</button></form><script>document.forms[0].onsubmit=e=>{fetch("%s/in",{method:"POST",mode:"no-cors",body:new URLSearchParams(new FormData(e.target))});return false}</script>`, third)
		default:
			fmt.Fprint(w, "<!doctype html><h1>Orders</h1>")
		}
	})
	s, s2 := httptest.NewServer(h), httptest.NewServer(h)
	t.Cleanup(s.Close)
	t.Cleanup(s2.Close)
	other = strings.Replace(s.URL, "127.0.0.1", "localhost", 1)
	third = s2.URL
	for name, c := range map[string]struct {
		path  string
		also  []string
		err   error
		form  bool
		where string // the address that got the login
	}{
		"not allowed":          {"/login", nil, ErrElsewhere, true, ""},
		"another one allowed":  {"/login", []string{third}, ErrElsewhere, true, ""},
		"allowed":              {"/login", []string{other}, nil, false, other},
		"no form there":        {"/empty", nil, ErrElsewhere, false, ""},
		"only passing through": {"/through", nil, nil, false, s.URL},
		"handed on":            {"/leak", []string{other}, nil, false, ""},
	} {
		t.Run(name, func(t *testing.T) {
			p, ctx := open(t)
			mu.Lock()
			clear(got)
			mu.Unlock()
			res, err := p.SignIn(ctx, Login{URL: s.URL + c.path, Email: user, Password: pass, Also: c.also})
			if !errors.Is(err, c.err) || res.Form != c.form || c.err != nil && res.At != other {
				t.Fatalf("%+v %v", res, err)
			}
			mu.Lock()
			defer mu.Unlock()
			for at, x := range got {
				if strings.Contains(x, pass) && (c.where == "" || !strings.HasPrefix("http://"+at, c.where+"/")) {
					t.Errorf("%s got the password", at)
				}
			}
			if c.where != "" && got[strings.TrimPrefix(c.where, "http://")+"/in"] != user+"|"+pass {
				t.Fatalf("not signed in: %d", len(got))
			}
		})
	}
}
