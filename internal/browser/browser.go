// Package browser runs a private Chromium window (Chrome, Edge or Brave)
// that only 1Key controls. Commands travel over an inherited pipe, never a
// network port, so no other program can attach to it. It has its own empty
// profile, no extensions, and pages for signed-in sites live in memory only.
//
// This package never logs what it sends: a sign-in carries a password.
package browser

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var (
	ErrNoBrowser = errors.New("1Key needs Chrome, Edge or Brave to open a window, and none was found")
	ErrClosed    = errors.New("the browser window was closed")
)

// Options for Launch.
type Options struct {
	Exe        string   // empty: Find()
	ProfileDir string   // created, private to this launch, removed on Close
	AppURL     string   // opens as a plain app window without address bar
	ExtraArgs  []string // tests only
	Headless   bool     // tests only
	Open       bool     // tests only: leave its memory open to other programs
	Strict     bool     // only code signed by Microsoft may run in it; Edge only
}

type message struct {
	ID        int64           `json:"id,omitempty"`
	Method    string          `json:"method,omitempty"`
	Params    json.RawMessage `json:"params,omitempty"`
	SessionID string          `json:"sessionId,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
	Error     *struct {
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

// Browser is one running browser process.
type Browser struct {
	proc    process
	w       io.WriteCloser
	r       io.ReadCloser
	profile string
	open    bool // Options.Open
	strict  bool // Options.Strict

	mu      sync.Mutex
	next    int64
	waiting map[int64]chan message
	events  map[int]func(session, method string, params json.RawMessage)
	nextEv  int
	done    chan struct{}
	cleaned chan struct{} // the process has ended and its folder is gone
	removed bool          // its folder is gone; set before cleaned is closed
	once    sync.Once

	shieldMu sync.Mutex
}

type process interface {
	Wait() error
	Kill() error
	Pid() int
}

// hardenProfile turns off Chrome's own password manager and autofill before
// it starts, so no "Save password?" bubble ever appears over a 1Key sign-in
// and nothing it types is kept by the browser. A fresh profile reads these
// preferences on first launch.
func hardenProfile(dir string) error {
	if err := os.MkdirAll(filepath.Join(dir, "Default"), 0o700); err != nil {
		return err
	}
	prefs := []byte(`{"credentials_enable_service":false,"credentials_enable_autosignin":false,` +
		`"profile":{"password_manager_enabled":false,"password_manager_leak_detection":false,"password_manager_allow_show_passwords":false},` +
		`"password_manager":{"leak_detection":false},` +
		`"autofill":{"enabled":false,"profile_enabled":false,"credit_card_enabled":false}}`)
	return os.WriteFile(filepath.Join(dir, "Default", "Preferences"), prefs, 0o600)
}

// Launch starts the browser. Close it when done.
func Launch(o Options) (*Browser, error) {
	exe := o.Exe
	if exe == "" {
		if exe = Find(); exe == "" {
			return nil, ErrNoBrowser
		}
	}
	if err := hardenProfile(o.ProfileDir); err != nil {
		_ = os.RemoveAll(o.ProfileDir)
		return nil, errors.New("could not create the browser window's folder")
	}
	size := "1080,760"
	if o.AppURL != "" {
		size = "480,740" // the 1Key window is a small one
	}
	args := []string{
		"--user-data-dir=" + o.ProfileDir,
		"--no-first-run", "--no-default-browser-check", "--disable-extensions", "--disable-component-extensions-with-background-pages",
		"--disable-sync", "--disable-background-networking", "--disable-component-update", "--disable-default-apps",
		"--disable-domain-reliability", "--disable-breakpad", "--disable-crash-reporter", "--metrics-recording-only", "--no-pings", "--no-service-autorun",
		"--disable-features=CalculateNativeWinOcclusion,DnsOverHttpsUpgrade,Translate,SpareRendererForSitePerProcess,OptimizationHints,MediaRouter,AutofillServerCommunication,AutofillEnableAccountWalletStorage,PasswordManagerOnboarding,PasswordGeneration,PasswordLeakDetection,msEdgeWelcomePage,msImplicitSignin,SafeBrowsingHashPrefixRealTimeLookups,msSmartScreenProtection",
		// What the browser itself (not a page) would ask Google leads nowhere.
		"--gaia-url=http://127.0.0.1:1/", "--google-base-url=http://127.0.0.1:1/", "--brave-stats-updater-server=http://127.0.0.1:1",
		// Any program can change the Windows proxy setting, and could then stand
		// between this browser and the website.
		"--no-proxy-server",
		// Network traffic is handled in the main process, not in a helper: it
		// is the one process no other program could ever open.
		"--enable-features=NetworkServiceInProcess2",
		"--window-size=" + size,
	}
	if o.Headless {
		args = append(args, "--headless=new")
	}
	const rules = "--host-resolver-rules="
	own := rules + makersHosts
	for _, a := range o.ExtraArgs { // only the last such setting would count
		if more, ok := strings.CutPrefix(a, rules); ok {
			own += " , " + more
		} else {
			args = append(args, a)
		}
	}
	args = append(args, own)
	if o.AppURL != "" {
		args = append(args, "--app="+o.AppURL)
	} else {
		args = append(args, "--no-startup-window")
	}
	p, r, w, err := start(exe, args, o.Open, o.Strict)
	if err != nil {
		_ = os.RemoveAll(o.ProfileDir)
		return nil, errors.New("could not start the browser window")
	}
	b := &Browser{proc: p, r: r, w: w, profile: o.ProfileDir, open: o.Open, strict: o.Strict, waiting: map[int64]chan message{},
		events: map[int]func(string, string, json.RawMessage){}, done: make(chan struct{}), cleaned: make(chan struct{})}
	go b.read()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := b.Call(ctx, "", "Browser.getVersion", nil, nil); err != nil {
		b.Close()
		return nil, errors.New("the browser window did not answer")
	}
	go b.keepShielded()
	return b, nil
}

// LaunchWindow starts the browser for the 1Key window. Edge comes first: it can
// run with only Microsoft-signed code in it, so that no other program can put
// its own code into the window where the passphrase is typed. Chrome and Brave
// do not run that way.
func LaunchWindow(o Options) (*Browser, error) {
	if exe := findEdge(); exe != "" && o.Exe == "" {
		s := o
		s.Exe, s.Strict = exe, true
		if b, err := Launch(s); err == nil {
			return b, nil
		}
	}
	return Launch(o)
}

// Strict reports whether only Microsoft-signed code can run in the browser.
func (b *Browser) Strict() bool { return b.strict }

// makersHosts are never reached: browsers ask them things by themselves. Edge
// for one sends the address of every page, and Chromium fetches a dictionary. No website signs in there
// (Bing signs in at login.live.com).
const makersHosts = "MAP edge.microsoft.com ~NOTFOUND , MAP *.smartscreen.microsoft.com ~NOTFOUND , MAP arc.msn.com ~NOTFOUND , " +
	"MAP www.bing.com ~NOTFOUND , MAP usage-ping.brave.com ~NOTFOUND , MAP redirector.gvt1.com ~NOTFOUND"

// keepShielded closes helper processes that start later, for a new page for
// example. Before a password is typed, SignIn checks again and stops if any
// is open.
func (b *Browser) keepShielded() {
	t := time.NewTicker(50 * time.Millisecond) // a sweep takes about 0.1 ms
	defer t.Stop()
	for {
		select {
		case <-b.done:
			return
		case <-t.C:
			_ = b.Shield()
		}
	}
}

func (b *Browser) read() {
	br := bufio.NewReaderSize(b.r, 1<<16)
	for {
		raw, err := br.ReadBytes(0)
		if err != nil {
			break
		}
		var m message
		if json.Unmarshal(raw[:len(raw)-1], &m) != nil {
			continue
		}
		if m.ID != 0 {
			b.mu.Lock()
			ch := b.waiting[m.ID]
			delete(b.waiting, m.ID)
			b.mu.Unlock()
			if ch != nil {
				ch <- m
			}
			continue
		}
		b.mu.Lock()
		fs := make([]func(string, string, json.RawMessage), 0, len(b.events))
		for _, f := range b.events {
			fs = append(fs, f)
		}
		b.mu.Unlock()
		for _, f := range fs {
			f(m.SessionID, m.Method, m.Params)
		}
	}
	b.shut()
}

// How long closing may take: ending the processes, then deleting the folder.
// Close waits for both, so that 1Key does not end in the middle of it.
const (
	endWait    = 5 * time.Second
	removeWait = 5 * time.Second
	closeWait  = endWait + removeWait + 2*time.Second
)

func (b *Browser) shut() {
	b.once.Do(func() {
		close(b.done)
		_ = b.w.Close()
		go func() {
			defer close(b.cleaned)
			t := time.AfterFunc(closeGrace, func() { _ = b.proc.Kill() })
			_ = b.proc.Wait()
			t.Stop()
			_ = b.r.Close()
			// Helpers and virus scanners may hold files for a moment.
			for end := time.Now().Add(removeWait); ; time.Sleep(250 * time.Millisecond) {
				b.removed = os.RemoveAll(b.profile) == nil
				if b.removed || time.Now().After(end) {
					return
				}
			}
		}()
	})
}

// Done is closed when the browser has gone.
func (b *Browser) Done() <-chan struct{} { return b.done }

// Pid is the main browser process.
func (b *Browser) Pid() int { return b.proc.Pid() }

// Close ends the browser and everything signed in to it, and deletes its
// folder. It reports whether the folder is gone. If another program keeps a
// file in it open for longer, 1Key deletes the folder when it next starts.
func (b *Browser) Close() bool { return b.CloseWithin(closeWait) }

// CloseWithin is Close with a chosen wait.
func (b *Browser) CloseWithin(d time.Duration) bool {
	if closeGrace > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = b.Call(ctx, "", "Browser.close", nil, nil)
		cancel()
	}
	b.shut()
	select {
	case <-b.cleaned:
		return b.removed
	case <-time.After(d):
		return false
	}
}

// onEvent registers f for every event; the returned func removes it. f runs
// on the reader goroutine and must not block or call the browser directly.
func (b *Browser) onEvent(f func(session, method string, params json.RawMessage)) func() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.nextEv++
	id := b.nextEv
	b.events[id] = f
	return func() { b.mu.Lock(); delete(b.events, id); b.mu.Unlock() }
}

// Call sends one command. Errors never include params.
func (b *Browser) Call(ctx context.Context, session, method string, params, out any) error {
	p := json.RawMessage("{}")
	if params != nil {
		j, err := json.Marshal(params)
		if err != nil {
			return errors.New("browser: bad command")
		}
		p = j
	}
	ch := make(chan message, 1)
	b.mu.Lock()
	b.next++
	id := b.next
	b.waiting[id] = ch
	raw, err := json.Marshal(message{ID: id, Method: method, Params: p, SessionID: session})
	if err == nil {
		_, err = b.w.Write(append(raw, 0))
	}
	clear(raw)
	b.mu.Unlock()
	if err != nil {
		return ErrClosed
	}
	select {
	case m := <-ch:
		if m.Error != nil {
			return errors.New("browser: " + method + " was refused")
		}
		if out != nil {
			return json.Unmarshal(m.Result, out)
		}
		return nil
	case <-b.done:
		return ErrClosed
	case <-ctx.Done():
		b.mu.Lock()
		delete(b.waiting, id)
		b.mu.Unlock()
		return ctx.Err()
	}
}

func firstFile(paths []string) string {
	for _, p := range paths {
		if p == "" || strings.HasPrefix(p, string(filepath.Separator)+"Google") {
			continue
		}
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}
