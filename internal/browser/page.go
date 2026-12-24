package browser

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

//go:embed page.js
var pageJS string

// Outcomes of SignIn the caller explains to the user.
var (
	ErrElsewhere  = errors.New("the sign-in page is on a different site")
	ErrNoForm     = errors.New("no sign-in form was found on the page")
	ErrNotSignIn  = errors.New("the page is not a plain sign-in form")
	ErrNeedsEmail = errors.New("the website asks for an email address and only a username is saved")
	ErrNeedsPhone = errors.New("the website asks for a phone number and none is saved")
	ErrNeedsMore  = errors.New("the website asks for something more than a login")
	ErrHuman      = errors.New("the website is checking that a person is there")
	ErrCode       = errors.New("the website sent a code or link instead of asking for the password")
	ErrNoPassword = errors.New("the website did not go on to ask for a password")
	ErrFramed     = errors.New("the sign-in form is in a frame of another address")
	ErrGone       = errors.New("that element is no longer on the page; read the page again")
	ErrRefused    = errors.New("that element cannot be used this way")
	ErrPage       = errors.New("the page did not respond")
)

// Page is one site opened in its own in-memory session (no cookies or
// history shared with anything else; all of it is gone after Close).
type Page struct {
	b       *Browser
	mu      sync.Mutex
	context string
	target  string
	session string
	world   int64
	scheme  string // of the saved link
	strayed bool   // the agent typed something, or opened a page of its choice
	closed  chan struct{}
	once    sync.Once
	unhook  func()
	gone    chan struct{}
}

// View is what may be read off a page.
type View struct {
	URL   string `json:"url"`
	Title string `json:"title"`
	Text  string `json:"text"`
	More  int    `json:"more"`
	Cut   bool   `json:"cut,omitempty"` // a very long page: the end is missing
}

// NewPage opens an empty page.
func (b *Browser) NewPage(ctx context.Context) (*Page, error) {
	var c struct {
		ID string `json:"browserContextId"`
	}
	if err := b.Call(ctx, "", "Target.createBrowserContext", map[string]any{"disposeOnDetach": true}, &c); err != nil {
		return nil, err
	}
	p := &Page{b: b, context: c.ID, gone: make(chan struct{}), closed: make(chan struct{})}
	var t struct {
		ID string `json:"targetId"`
	}
	err := b.Call(ctx, "", "Target.createTarget", map[string]any{"url": "about:blank", "browserContextId": c.ID, "newWindow": true}, &t)
	if err == nil {
		p.target = t.ID
		p.session, err = b.attach(ctx, t.ID)
	}
	if err == nil {
		err = b.Call(ctx, "", "Browser.setDownloadBehavior", map[string]any{"behavior": "deny", "browserContextId": c.ID, "eventsEnabled": true}, nil)
	}
	if err != nil {
		p.Close()
		return nil, err
	}
	var once sync.Once
	go func() { // a browser that crashed or was ended takes its pages along
		select {
		case <-b.Done():
			once.Do(func() { close(p.gone) })
		case <-p.closed:
		}
	}()
	p.unhook = b.onEvent(func(session, method string, params json.RawMessage) {
		switch {
		case method == "Target.detachedFromTarget" && strings.Contains(string(params), p.session):
			once.Do(func() { close(p.gone) })
		case method == "Target.targetCreated" && strings.Contains(string(params), `"devtools://`):
			// Someone opened developer tools on this window: they can read
			// the whole page, so the page ends.
			go p.Close()
		case session == p.session && method == "Page.javascriptDialogOpening":
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = b.Call(ctx, p.session, "Page.handleJavaScriptDialog", map[string]any{"accept": false}, nil)
			}()
		}
	})
	if err := b.Call(ctx, "", "Target.setDiscoverTargets", map[string]any{"discover": true}, nil); err != nil {
		p.Close()
		return nil, err
	}
	if err := b.Call(ctx, p.session, "Page.enable", nil, nil); err != nil {
		p.Close()
		return nil, err
	}
	return p, nil
}

func (b *Browser) attach(ctx context.Context, target string) (string, error) {
	var s struct {
		ID string `json:"sessionId"`
	}
	err := b.Call(ctx, "", "Target.attachToTarget", map[string]any{"targetId": target, "flatten": true}, &s)
	return s.ID, err
}

// Gone is closed when the user closed the page.
func (p *Page) Gone() <-chan struct{} { return p.gone }

// Ended is closed by Close.
func (p *Page) Ended() <-chan struct{} { return p.closed }

// Close ends the page and forgets its session.
func (p *Page) Close() {
	p.once.Do(func() { close(p.closed) })
	if p.unhook != nil {
		p.unhook()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = p.b.Call(ctx, "", "Target.disposeBrowserContext", map[string]any{"browserContextId": p.context}, nil)
}

// call sends a command to the page. The browser never answers one that was
// under way when the page closed, so that ends it here.
func (p *Page) call(ctx context.Context, method string, params, out any) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	go func() {
		select {
		case <-p.closed:
		case <-p.gone:
		case <-ctx.Done():
		}
		stop()
	}()
	return p.b.Call(ctx, p.session, method, params, out)
}

// run calls __k.<fn>(args) in the isolated world.
func (p *Page) run(ctx context.Context, fn string, out any, args ...any) error {
	if args == nil {
		args = []any{}
	}
	av := make([]map[string]any, len(args))
	for i, a := range args {
		av[i] = map[string]any{"value": a}
	}
	for try := 0; ; try++ {
		if p.world == 0 {
			var w struct {
				ID int64 `json:"executionContextId"`
			}
			if err := p.call(ctx, "Page.createIsolatedWorld", map[string]any{"frameId": p.target, "worldName": "1key"}, &w); err != nil {
				return ErrPage
			}
			if err := p.call(ctx, "Runtime.evaluate", map[string]any{"expression": pageJS, "contextId": w.ID}, nil); err != nil {
				return ErrPage
			}
			p.world = w.ID
		}
		var r struct {
			Result struct {
				Value json.RawMessage `json:"value"`
			} `json:"result"`
			Exception json.RawMessage `json:"exceptionDetails"`
		}
		err := p.call(ctx, "Runtime.callFunctionOn", map[string]any{
			"functionDeclaration": "function(...a){return globalThis.__k." + fn + "(...a)}", "arguments": av,
			"executionContextId": p.world, "returnByValue": true, "userGesture": true,
		}, &r)
		if err != nil {
			p.world = 0 // the page navigated; its world went with it
			if try == 0 && ctx.Err() == nil && !errors.Is(err, ErrClosed) {
				continue
			}
			return ErrPage
		}
		if r.Exception != nil {
			return ErrPage
		}
		if out != nil && len(r.Result.Value) > 0 {
			return json.Unmarshal(r.Result.Value, out)
		}
		return nil
	}
}

// settle waits until the page has loaded and stopped changing.
func (p *Page) settle(ctx context.Context, most time.Duration) {
	ctx, cancel := context.WithTimeout(ctx, most)
	defer cancel()
	type st struct {
		Ready string `json:"ready"`
		Size  int    `json:"size"`
		URL   string `json:"url"`
	}
	var last st
	for same := 0; same < 2; {
		select {
		case <-ctx.Done():
			return
		case <-time.After(200 * time.Millisecond):
		}
		var now st
		if p.run(ctx, "status", &now) == nil && now.Ready == "complete" && now == last {
			same++
		} else {
			same = 0
		}
		last = now
	}
}

// Open goes to a web address.
func (p *Page) Open(ctx context.Context, addr string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.strayed = true
	return p.open(ctx, addr)
}

func (p *Page) open(ctx context.Context, addr string) error {
	p.world = 0
	var r struct {
		ErrorText string `json:"errorText"`
	}
	if err := p.call(ctx, "Page.navigate", map[string]any{"url": addr}, &r); err != nil || r.ErrorText != "" {
		return errors.New("the website could not be opened")
	}
	p.settle(ctx, 15*time.Second)
	return nil
}

// Login is what SignIn needs. Nothing here is ever returned.
type Login struct {
	URL      string // the sign-in page
	Email    string
	Username string // or an email address, if Email is empty, or a phone number
	Password string
	// Also are further addresses ("https://id.example.com") the user allowed for
	// this login, because the website signs people in there.
	Also []string
}

// phone is the username if that is a phone number.
func (l Login) phone() string {
	digits := 0
	for _, c := range l.Username {
		switch {
		case c >= '0' && c <= '9':
			digits++
		case !strings.ContainsRune("+-(). ", c):
			return ""
		}
	}
	if digits < 7 || digits > 15 {
		return ""
	}
	return l.Username
}

// names tells the two apart: what to give a site that asks for an email
// address, and what one that asks for a username. One of them can be empty.
func (l Login) names() (email, name string) {
	switch {
	case l.Email == "" && strings.Contains(l.Username, "@"):
		return l.Username, ""
	case strings.EqualFold(l.Email, l.Username):
		return l.Email, ""
	}
	return l.Email, l.Username
}

// origins are the addresses at which the login for u may be typed: its own,
// and the same with or without "www.", between which websites send people back
// and forth. No other name counts, however similar.
func origins(u *url.URL) []string {
	host := strings.TrimSuffix(strings.ToLower(u.Host), ":443")
	out := []string{u.Scheme + "://" + host}
	twin, had := strings.CutPrefix(host, "www.")
	if !had {
		twin = "www." + host
	}
	// Below a hosting service every name, also www, can be a stranger's.
	if name, _, _ := strings.Cut(host, ":"); strings.Contains(strings.TrimPrefix(name, "www."), ".") && !sharedEnding.MatchString(name) {
		out = append(out, u.Scheme+"://"+twin)
	}
	return out
}

// SignInResult says how a sign-in went.
type SignInResult struct {
	At     string
	Still  bool
	Unsent bool
	// TwoFA is "needed" when the site asks for a 2FA / one-time code after the
	// password: 1Key never enters it, so the user must finish in the window.
	TwoFA string
	// Lacks is "email" or "username" when the site asks for that one and only
	// the other one is saved.
	Lacks string
	// Typed is the address of the page where the password was filled in.
	Typed string
	// Form, with ErrElsewhere: there is a sign-in form at that other address.
	Form bool
	// Asks, with ErrNeedsMore, is what the website calls the other box.
	Asks string
}

type fillResult struct {
	State string `json:"state"`
	At    string `json:"at"`
	Gave  string `json:"gave"`
	Lacks string `json:"lacks"`
	Ask   string `json:"ask"`
}

// SignIn fills in and submits the form on login.URL. The fields are filled
// only while the page's own origin is one of origins(login.URL) or login.Also, in
// one step the page cannot interrupt, and the page only ever gets a stand-in for the
// password (swapper). At is set with ErrElsewhere and ErrFramed. Still reports that the form
// is still showing afterwards (wrong password, or one more step). Unsent
// reports that the stand-in never left the page as it was: the website held the
// form back, or it works on the password inside the page, which 1Key does not
// hand it.
func (p *Page) SignIn(ctx context.Context, l Login) (r SignInResult, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	u, err := url.Parse(l.URL)
	if err != nil {
		return r, ErrNoForm
	}
	p.scheme = u.Scheme
	standIn, err := newStandIn()
	if err != nil {
		return r, err
	}
	sw, err := p.startSwap(ctx, u.Host, standIn, l.Password)
	if err != nil {
		return r, ErrPage
	}
	defer sw.stop()
	for _, o := range l.Also {
		if a, err := url.Parse(o); err == nil && a.Host != "" {
			sw.also = append(sw.also, a.Host)
		}
	}
	err = p.signIn(ctx, l, u, standIn, sw, &r)
	r.Unsent = err == nil && r.Still && r.TwoFA == "" && sw.swapped.Load() == 0
	return r, err
}

func (p *Page) signIn(ctx context.Context, l Login, u *url.URL, password string, sw *swapper, res *SignInResult) error {
	at := append(origins(u), l.Also...)
	email, name := l.names()
	who := map[string]string{"email": email, "username": name, "phone": l.phone()}
	if err := p.b.Shield(); err != nil {
		return err
	}
	// Always the saved page, freshly opened: never a page or form the agent
	// went to. The one exception is that same page after the agent clicked
	// something on it (a cookie notice, a "Sign in" button) and typed nothing.
	var now struct {
		URL     string `json:"url"`
		Touched bool   `json:"touched"`
	}
	_ = p.run(ctx, "status", &now)
	if !samePage(now.URL, l.URL) || now.Touched || p.strayed {
		p.strayed = false
		if err := p.open(ctx, l.URL); err != nil {
			return err
		}
	}
	defer func() {
		wctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = p.run(wctx, "wipe", nil)
	}()
	deadline := time.Now().Add(15 * time.Second)
	given := []string{} // which of them the site has got
	loads := p.watchLoads(ctx)
	defer loads.stop()
	ready, human, presses := false, false, 0
	press := func(way string) (ok bool) {
		if presses >= 4 {
			return false
		}
		if _ = p.run(ctx, "press", &ok, at, way); ok {
			presses++
			ready = false
			deadline = time.Now().Add(15 * time.Second)
		}
		return ok
	}
	yes := func(what string) (ok bool) {
		_ = p.run(ctx, what, &ok)
		return ok
	}
	var other string            // the other website the page is at
	var arrived, sent time.Time // there, and when the site last got a name
	for none := 0; ; {
		if err := p.b.Shield(); err != nil {
			return err
		}
		var r fillResult
		if err := p.run(ctx, "fill", &r, at, who, password, given, ready); err != nil {
			return err
		}
		if r.Lacks != "" {
			res.Lacks = r.Lacks
		}
		switch r.State {
		case "seen":
			loads.quiet(ctx, 600*time.Millisecond, 8*time.Second)
			ready = true
			continue
		case "elsewhere":
			// Often only passing through. If it stays, look whether people sign
			// in there. Nothing is typed, and the page is not told any name.
			if r.At != other {
				other, arrived = r.At, time.Now()
			}
			var f fillResult
			_ = p.run(ctx, "fill", &f, []string{r.At}, placeholders(who), "", given, false)
			form := f.State == "seen" || f.State == "needs" || f.State == "more"
			if was := time.Since(arrived); form && was > 1200*time.Millisecond || was > 6*time.Second || time.Now().After(deadline) {
				res.At, res.Form, res.Lacks = r.At, form, ""
				return ErrElsewhere
			}
		case "not-sign-in":
			// A form for new accounts, perhaps, with a way to the other one.
			if presses > 0 || !press("start") {
				return ErrNotSignIn
			}
		case "needs":
			res.Lacks = "" // that is for a login that was given the other one
			if r.Lacks == "phone" && (press("email") || press("more") || presses == 0 && press("start")) {
				break
			}
			if r.Lacks == "phone" {
				return ErrNeedsPhone
			}
			return ErrNeedsEmail
		case "more":
			res.Asks = r.Ask
			return ErrNeedsMore
		case "no-form":
			// Many sites show the form only after "Sign in" is pressed, on the
			// same page or on the next, and some only after "with email" as
			// well. That is done when the page has had a moment to show a form
			// by itself. A check for a person often ends by itself, too.
			if none++; none >= 3 {
				if !human && yes("human") {
					human, deadline = true, time.Now().Add(15*time.Second)
				} else if press("start") || none >= 9 && press("last") {
					none = 0
				}
			}
		case "waiting":
			if was := time.Since(sent); was > 1500*time.Millisecond && press("password") {
				sent = time.Now()
			} else if was > 2500*time.Millisecond && press("more") {
				sent = time.Now()
			} else if was > 4*time.Second && yes("codeSent") {
				return ErrCode
			}
		case "user", "password":
			if r.State == "password" {
				res.Typed = r.At
			}
			time.Sleep(250 * time.Millisecond) // let the site react to the input
			how := ""
			for end := time.Now().Add(4 * time.Second); ; {
				if err := p.run(ctx, "submit", &how, at); err != nil {
					return ErrNoForm
				}
				if how != "wait" || time.Now().After(end) || ctx.Err() != nil {
					break
				}
				time.Sleep(200 * time.Millisecond)
			}
			switch {
			case how == "enter":
				p.enter(ctx)
			case how == "wait" && r.State == "password":
				res.Still = true // the button stayed off: Unsent
				return nil
			case how == "wait":
				return ErrNoPassword
			case how != "ok":
				return ErrNoForm
			}
			if r.State == "password" {
				p.settle(ctx, 12*time.Second)
				_ = p.run(ctx, "hasPassword", &res.Still)
				if res.Still {
					p.awaitAnswer(ctx, sw, &res.Still)
				}
				if !res.Still { // the password was taken; a 2FA step may follow
					var otp bool
					_ = p.run(ctx, "otpField", &otp)
					if otp {
						res.TwoFA = "needed"
					}
				}
				return nil
			}
			given = append(given, r.Gave)
			ready = false // the next step may be loading something too
			sent, deadline = time.Now(), time.Now().Add(15*time.Second)
		}
		if time.Now().After(deadline) {
			switch {
			case yes("human"):
				return ErrHuman
			case len(given) > 0 && yes("codeSent"):
				return ErrCode
			case len(given) > 0:
				return ErrNoPassword
			}
			if _ = p.run(ctx, "framed", &res.At); res.At != "" {
				return ErrFramed
			}
			return ErrNoForm
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(400 * time.Millisecond):
		}
	}
}

// placeholders says which names are saved without saying them.
func placeholders(who map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range who {
		if v != "" {
			out[k] = "x"
		} else {
			out[k] = ""
		}
	}
	return out
}

// enter presses the Enter key in the field that has the focus.
func (p *Page) enter(ctx context.Context) {
	for _, kind := range []string{"keyDown", "keyUp"} {
		key := map[string]any{"type": kind, "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13, "nativeVirtualKeyCode": 13}
		if kind == "keyDown" {
			key["text"] = "\r"
		}
		_ = p.call(ctx, "Input.dispatchKeyEvent", key, nil)
	}
}

// awaitAnswer waits while the form is still showing after it was sent. Some
// websites run a check first (such as reCAPTCHA) and only then send the login,
// while nothing on the page changes. After the login has gone out, the answer
// gets some time as well.
func (p *Page) awaitAnswer(ctx context.Context, sw *swapper, still *bool) {
	end, sent := time.Now().Add(10*time.Second), false
	for *still && time.Now().Before(end) {
		select {
		case <-ctx.Done():
			return
		case <-p.gone:
			return
		case <-p.closed:
			return
		case <-time.After(250 * time.Millisecond):
		}
		if !sent && sw.swapped.Load() > 0 {
			sent, end = true, time.Now().Add(5*time.Second)
		}
		_ = p.run(ctx, "hasPassword", still)
	}
	if !*still {
		p.settle(ctx, 5*time.Second)
	}
}

// loads follows which scripts and frames the page is still loading. A form can
// be there before the scripts that send it are, and pressing its button then
// does nothing or the wrong thing.
type loads struct {
	mu   sync.Mutex
	open map[string]bool
	last time.Time
	stop func()
}

func (p *Page) watchLoads(ctx context.Context) *loads {
	l := &loads{open: map[string]bool{}}
	off := p.b.onEvent(func(session, method string, params json.RawMessage) {
		if session != p.session || !strings.HasPrefix(method, "Network.") {
			return
		}
		var e struct {
			ID   string `json:"requestId"`
			Type string `json:"type"`
		}
		if json.Unmarshal(params, &e) != nil {
			return
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		switch {
		case method == "Network.requestWillBeSent" && (e.Type == "Script" || e.Type == "Document"):
			l.open[e.ID], l.last = true, time.Now()
		case l.open[e.ID] && (method == "Network.loadingFinished" || method == "Network.loadingFailed" || method == "Network.responseReceived" && e.Type == "Document"):
			delete(l.open, e.ID)
			l.last = time.Now()
		}
	})
	_ = p.call(ctx, "Network.enable", nil, nil) // without it, quiet waits its shortest time
	l.stop = func() {
		off()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = p.call(ctx, "Network.disable", nil, nil)
	}
	return l
}

// quiet returns once nothing has been loading for a while, counted from now on,
// or after most.
func (l *loads) quiet(ctx context.Context, while, most time.Duration) {
	since := time.Now()
	for end := since.Add(most); time.Now().Before(end); {
		select {
		case <-ctx.Done():
			return
		case <-time.After(50 * time.Millisecond):
		}
		l.mu.Lock()
		if l.last.After(since) {
			since = l.last
		}
		done := len(l.open) == 0 && time.Since(since) >= while
		l.mu.Unlock()
		if done {
			return
		}
	}
}

// samePage reports whether a page's address is the saved one, apart from the
// part after # and a "www." in front (origins).
func samePage(page, saved string) bool {
	x, err1 := url.Parse(page)
	y, err2 := url.Parse(saved)
	return err1 == nil && err2 == nil && slices.Contains(origins(y), origins(x)[0]) && strings.TrimSuffix(x.Path, "/") == strings.TrimSuffix(y.Path, "/") && x.RawQuery == y.RawQuery
}

// Read returns the whole page as text with numbered elements. It can hold the
// login: callers must clean it before showing any of it.
func (p *Page) Read(ctx context.Context) (View, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.b.Shield(); err != nil {
		return View{}, err
	}
	var v View
	err := p.run(ctx, "read", &v)
	return v, err
}

func outcome(s string, err error) error {
	switch {
	case err != nil:
		return err
	case s == "ok":
		return nil
	case s == "gone":
		return ErrGone
	default:
		return ErrRefused
	}
}

// Click presses element n of the last Read.
func (p *Page) Click(ctx context.Context, n int) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	var s string
	if err := p.run(ctx, "click", &s, n); err != nil {
		return err
	}
	err := outcome(s, nil)
	if err == nil {
		p.settle(ctx, 10*time.Second)
	}
	return err
}

// Type puts text in element n (or picks that option), then optionally sends
// the form.
func (p *Page) Type(ctx context.Context, n int, text string, enter bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.strayed = true
	var s string
	if err := p.run(ctx, "type", &s, n, text, enter); err != nil {
		return err
	}
	err := outcome(s, nil)
	if err == nil && enter {
		p.settle(ctx, 10*time.Second)
	}
	return err
}
