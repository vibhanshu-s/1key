package browser

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"sync"
	"time"
)

//go:embed page.js
var pageJS string

// Outcomes of SignIn the caller explains to the user.
var (
	ErrElsewhere = errors.New("the sign-in page is on a different site")
	ErrNoForm    = errors.New("no sign-in form was found on the page")
	ErrNotSignIn = errors.New("the page is not a plain sign-in form")
	ErrGone      = errors.New("that element is no longer on the page; read the page again")
	ErrRefused   = errors.New("that element cannot be used this way")
	ErrPage      = errors.New("the page did not respond")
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
	Username string
	Password string
}

// SignInResult says how a sign-in went.
type SignInResult struct {
	At     string
	Still  bool
	Unsent bool
	// TwoFA is "needed" when the site asks for a 2FA / one-time code after the
	// password: 1Key never enters it, so the user must finish in the window.
	TwoFA string
}

type fillResult struct {
	State string `json:"state"`
	At    string `json:"at"`
}

// SignIn fills in and submits the form on login.URL. The fields are filled
// only while the page's own origin is exactly login.URL's, in one step the
// page cannot interrupt, and the page only ever gets a stand-in for the
// password (swapper). At is set with ErrElsewhere. Still reports that the form
// is still showing afterwards (wrong password, or one more step). Unsent
// reports that the page never sent the stand-in as it was: such a website works
// on the password inside the page, which 1Key does not hand it.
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
	r.At, r.Still, r.TwoFA, err = p.signIn(ctx, l, u, standIn)
	r.Unsent = err == nil && r.Still && r.TwoFA == "" && sw.swapped.Load() == 0
	return r, err
}

func (p *Page) signIn(ctx context.Context, l Login, u *url.URL, password string) (at string, still bool, twoFA string, err error) {
	origin := u.Scheme + "://" + strings.ToLower(u.Host)
	origin = strings.TrimSuffix(origin, ":443")
	if err := p.b.Shield(); err != nil {
		return "", false, "", err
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
			return "", false, "", err
		}
	}
	defer func() {
		wctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = p.run(wctx, "wipe", nil)
	}()
	deadline := time.Now().Add(15 * time.Second)
	userDone := false
	for {
		if err := p.b.Shield(); err != nil {
			return "", false, "", err
		}
		var r fillResult
		if err := p.run(ctx, "fill", &r, origin, l.Username, password, userDone); err != nil {
			return "", false, "", err
		}
		switch r.State {
		case "elsewhere":
			return r.At, false, "", ErrElsewhere
		case "not-sign-in":
			return "", false, "", ErrNotSignIn
		case "user", "password":
			time.Sleep(250 * time.Millisecond) // let the site react to the input
			var ok bool
			if err := p.run(ctx, "submit", &ok, origin); err != nil || !ok {
				return "", false, "", ErrNoForm
			}
			if r.State == "password" {
				p.settle(ctx, 12*time.Second)
				_ = p.run(ctx, "hasPassword", &still)
				if !still { // the password was taken; a 2FA step may follow
					var otp bool
					_ = p.run(ctx, "otpField", &otp)
					if otp {
						twoFA = "needed"
					}
				}
				return "", still, twoFA, nil
			}
			userDone = true
		}
		if time.Now().After(deadline) {
			return "", false, "", ErrNoForm
		}
		select {
		case <-ctx.Done():
			return "", false, "", ctx.Err()
		case <-time.After(400 * time.Millisecond):
		}
	}
}

// samePage compares two addresses, apart from the part after #.
func samePage(a, b string) bool {
	x, err1 := url.Parse(a)
	y, err2 := url.Parse(b)
	return err1 == nil && err2 == nil && x.Scheme == y.Scheme && strings.EqualFold(x.Host, y.Host) && strings.TrimSuffix(x.Path, "/") == strings.TrimSuffix(y.Path, "/") && x.RawQuery == y.RawQuery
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
