package browser

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Offline makes a browser that can reach this computer only. The 1Key window
// uses it, so the window itself has no way to send anything anywhere.
//
// Chrome shows a warning bar over the window for the first option. The second
// one hides that bar; it is not used for the browser that opens websites.
//
// The rest saves about two thirds of the window's memory: this page needs no
// graphics card, so nothing is kept ready for one.
var Offline = []string{"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1", "--test-type",
	"--disable-gpu", "--in-process-gpu", "--renderer-process-limit=1"}

// Framed is for the window that goes into 1Key's own frame (internal/frame):
// without a title bar of the browser, and out of sight until it is in there.
var Framed = []string{"--kiosk", "--window-position=-32000,-32000"}

// Window is the app window opened with Options.AppURL.
type Window struct {
	b       *Browser
	mu      sync.Mutex
	target  string
	session string
	closed  chan struct{}
}

// AppWindow finds the window opened for Options.AppURL.
func (b *Browser) AppWindow(ctx context.Context, appURL string) (*Window, error) {
	w := &Window{b: b, closed: make(chan struct{})}
	for w.target == "" {
		var r struct {
			Infos []struct {
				ID   string `json:"targetId"`
				Type string `json:"type"`
				URL  string `json:"url"`
			} `json:"targetInfos"`
		}
		if err := b.Call(ctx, "", "Target.getTargets", nil, &r); err != nil {
			return nil, err
		}
		for _, t := range r.Infos {
			if t.Type == "page" && strings.HasPrefix(t.URL, appURL) {
				w.target = t.ID
			}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	var err error
	if w.session, err = b.attach(ctx, w.target); err != nil {
		return nil, err
	}
	var once sync.Once
	end := func() { once.Do(func() { close(w.closed) }) }
	b.onEvent(func(_, method string, params json.RawMessage) {
		if method == "Target.detachedFromTarget" && strings.Contains(string(params), w.session) {
			end()
		}
	})
	go func() { <-b.Done(); end() }()
	return w, nil
}

// Closed is closed when the user closes the window.
func (w *Window) Closed() <-chan struct{} { return w.closed }

// Focus brings the window to the front.
func (w *Window) Focus(ctx context.Context) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var r struct {
		ID     int `json:"windowId"`
		Bounds struct {
			State string `json:"windowState"`
		} `json:"bounds"`
	}
	if w.b.Call(ctx, "", "Browser.getWindowForTarget", map[string]any{"targetId": w.target}, &r) == nil && r.Bounds.State == "minimized" {
		_ = w.b.Call(ctx, "", "Browser.setWindowBounds", map[string]any{"windowId": r.ID, "bounds": map[string]any{"windowState": "normal"}}, nil)
	}
	_ = w.b.Call(ctx, w.session, "Page.bringToFront", nil, nil)
}

// Eval runs a script in the window and returns its result as text, for tests.
func (w *Window) Eval(ctx context.Context, script string) (string, error) {
	var r struct {
		Result struct {
			Value any `json:"value"`
		} `json:"result"`
		Exception json.RawMessage `json:"exceptionDetails"`
	}
	if err := w.b.Call(ctx, w.session, "Runtime.evaluate", map[string]any{"expression": script, "awaitPromise": true, "returnByValue": true}, &r); err != nil {
		return "", err
	}
	if r.Exception != nil {
		return "", fmt.Errorf("window: %s", r.Exception)
	}
	return fmt.Sprint(r.Result.Value), nil
}
