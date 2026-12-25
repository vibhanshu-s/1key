package main

import (
	"context"
	"errors"
	"os"
	"sync"
	"time"

	"1api.local/core/internal/browser"
	"1api.local/core/internal/frame"
)

// Variables for the tests.
var (
	tuneWindow = applyWindowHooks
	frameExe   = os.Executable
)

// appWindow shows and re-shows the 1Key window: a browser's window in a frame
// of ours, or, where there is no frame, as the browser draws it.
type appWindow struct {
	mu     sync.Mutex
	srv    *server
	b      *browser.Browser
	w      *browser.Window
	framed bool
	f      *frame.Frame // also the tray icon; stays while the app runs
	gone   chan struct{}
}

func (a *appWindow) show() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if a.w != nil {
		select {
		case <-a.w.Closed():
			a.b.Close()
			a.w = nil
		default:
			a.front(ctx)
			return nil
		}
	}
	a.startFrame()
	if a.f != nil {
		if a.launch(ctx, true) == nil {
			return nil
		}
		a.f.Hide()
	}
	return a.launch(ctx, false)
}

func (a *appWindow) front(ctx context.Context) {
	if a.framed {
		a.f.Show()
	} else {
		a.w.Focus(ctx)
	}
}

// startFrame starts the frame if it is not running. Without one the window
// still opens, and Settings says what is missing.
func (a *appWindow) startFrame() {
	if a.f != nil {
		select {
		case <-a.f.Done():
			a.f = nil
		default:
			return
		}
	}
	o := browser.Options{}
	if tuneWindow(&o); o.Headless {
		return // tests without any window
	}
	exe, err := frameExe()
	if err != nil {
		return
	}
	f, err := frame.Start(exe, a.asked)
	if err != nil {
		return
	}
	a.f = f
	go func() { // the tray icon says whether 1Key is locked
		last := true
		for {
			if svc := a.srv.svc.Load(); (svc == nil || svc.Locked()) != last {
				last = !last
				f.State(last)
			}
			select {
			case <-f.Done():
				return
			case <-time.After(500 * time.Millisecond):
			}
		}
	}()
}

// asked handles what the user does with the frame's buttons and tray icon.
func (a *appWindow) asked(event string) {
	switch event {
	case frame.Open:
		_ = a.show()
	case frame.Lock:
		if svc := a.srv.svc.Load(); svc != nil {
			svc.Lock()
		}
	case frame.Quit:
		noteQuit()
		a.srv.quit()
	case frame.Closed, frame.Lost:
		a.mu.Lock()
		b := a.b
		if a.w == nil {
			b = nil
		}
		a.mu.Unlock()
		if b != nil {
			b.Close()
		}
	}
}

func (a *appWindow) launch(ctx context.Context, framed bool) error {
	s := a.srv
	dir, err := windowDir("app")
	if err != nil {
		return err
	}
	o := browser.Options{ProfileDir: dir, AppURL: browser.BlankPage, ExtraArgs: browser.Offline}
	if framed {
		o.ExtraArgs = append(append([]string(nil), o.ExtraArgs...), browser.Framed...)
	}
	tuneWindow(&o)
	b, err := browser.LaunchWindow(o)
	if err != nil {
		return err
	}
	page := s.ctl.OpenWindow()
	w, err := b.AppWindow(ctx, browser.BlankPage)
	if err == nil {
		err = b.Shield()
	}
	if err == nil && framed {
		err = a.f.Take(ctx, b.Pid())
	}
	page.NoPictures, page.OnlySigned = framed, b.Strict()
	if err == nil {
		err = w.Serve(ctx, page) // everything over the private pipe
	}
	if err != nil {
		page.Close()
		b.Close()
		return errors.New("the 1Key window could not be opened")
	}
	a.b, a.w, a.framed = b, w, framed
	if framed {
		a.f.Show()
	}
	noteTestLink(s.ctl.NewWindowURL)
	f := a.f
	go func() {
		<-w.Closed()
		page.Close()
		a.mu.Lock()
		if a.w == w {
			if framed {
				f.Hide()
			}
			a.b.Close()
			a.w = nil
		}
		a.mu.Unlock()
		select {
		case a.gone <- struct{}{}:
		default:
		}
	}()
	return nil
}

func (a *appWindow) open() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.w != nil
}

// end closes the window and the tray icon for good. It reports whether the
// window's folder is gone.
func (a *appWindow) end() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.f != nil {
		a.f.Hide()
	}
	gone := true
	if a.b != nil {
		gone = a.b.Close()
	}
	if a.f != nil {
		a.f.Close()
	}
	return gone
}
