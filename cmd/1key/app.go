package main

// The 1Key app: one window, one passphrase. Double-clicking 1key.exe (or
// running it without arguments) starts it.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"1api.local/core/internal/browser"
	"1api.local/core/internal/gateway"
	"1api.local/core/internal/logx"
	"1api.local/core/internal/onekey"
)

// server is everything `1key run` and the app share.
type server struct {
	dir   string
	cfg   onekey.Config
	lg    *logx.Logger
	ctl   *onekey.ControlServer
	ri    onekey.RunInfo
	proxy atomic.Pointer[gateway.Proxy]
	agent atomic.Pointer[gateway.Proxy]
	svc   atomic.Pointer[onekey.Service]
	http  []*http.Server
	errc  chan error
	ended chan struct{}
	once  sync.Once
	pages pageHost
}

func lateProxy(p *atomic.Pointer[gateway.Proxy]) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h := p.Load(); h != nil {
			h.ServeHTTP(w, r)
			return
		}
		http.Error(w, "1Key is not set up yet", http.StatusServiceUnavailable)
	})
}

// attach connects an opened vault to the proxies, agents and run.json.
func (s *server) attach(svc *onekey.Service, onAsk func()) error {
	opts := gateway.ProxyOptions{Resolver: svc, Logger: s.lg, Port: s.cfg.ProxyPort}
	applyTestHooks(&opts)
	p, err := gateway.NewProxy(opts)
	if err != nil {
		return err
	}
	opts.Resolver = svc.AgentResolver()
	ap, err := gateway.NewProxy(opts)
	if err != nil {
		return err
	}
	svc.SetOnLock(func() { p.CloseIdle(); ap.CloseIdle() })
	open := s.pages.open
	if !desktop {
		open = nil // no website sign-ins there
	}
	svc.SetAgentHooks(onAsk, open)
	if err := onekey.WriteRunInfo(s.dir, s.ri); err != nil {
		return err
	}
	s.proxy.Store(p)
	s.agent.Store(ap)
	s.svc.Store(svc)
	return nil
}

// newServer listens and starts serving. svc is nil until 1Key is set up.
func newServer(dir string, cfg onekey.Config, lg *logx.Logger, svc *onekey.Service, onAsk, show func(), ready func(*server)) (*server, error) {
	proxyLn, err := onekey.ListenLoopback("127.0.0.1:" + strconv.Itoa(cfg.ProxyPort))
	if err != nil {
		return nil, err
	}
	ctlLn, err := onekey.ListenLoopback("127.0.0.1:0")
	if err != nil {
		proxyLn.Close()
		return nil, err
	}
	s := &server{dir: dir, cfg: cfg, lg: lg, errc: make(chan error, 2), ended: make(chan struct{})}
	token := onekey.RandomToken()
	s.ctl = onekey.NewControlServer(svc, cfg.ProxyPort, token)
	s.ctl.SetPort(ctlLn.Addr().(*net.TCPAddr).Port)
	s.ri = onekey.RunInfo{PID: os.Getpid(), ProxyAddr: proxyLn.Addr().String(), ControlAddr: ctlLn.Addr().String(), ControlToken: token}
	exe, err := os.Executable()
	if err != nil {
		exe = "1key"
	}
	s.ctl.SetApp(onekey.AppOptions{
		Exe: exe,
		Setup: func(ctx context.Context, pass []byte, replace bool) (*onekey.Service, error) {
			return s.renew(ctx, replace, onAsk, func(o onekey.Options) (*onekey.Service, error) {
				if err := onekey.Setup(ctx, dir, pass, o); err != nil {
					return nil, err
				}
				n, err := onekey.Open(ctx, dir, onekey.Options{Logger: lg})
				if err != nil {
					return nil, err
				}
				if err := n.Unlock(ctx, pass); err != nil {
					n.Close()
					return nil, err
				}
				return n, nil
			})
		},
		Restore: func(ctx context.Context, data, pass []byte, replace bool) (*onekey.Service, error) {
			return s.renew(ctx, replace, onAsk, func(o onekey.Options) (*onekey.Service, error) {
				return onekey.Restore(ctx, dir, data, pass, o)
			})
		},
		BackupDir: backupDir, ShowBackups: showFolder,
		Show: show, Quit: s.quit, Home: userHome, AgentProxy: lateProxy(&s.agent), Terminal: !desktop,
	})
	s.http = []*http.Server{
		{Handler: lateProxy(&s.proxy), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 1 << 20, ErrorLog: lg.StdLogger()},
		{Handler: s.ctl, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 125 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 64 << 10, ErrorLog: lg.StdLogger()},
	}
	if ready != nil {
		ready(s) // before anything can call onAsk or show
	}
	if svc != nil {
		if err := s.attach(svc, onAsk); err != nil {
			proxyLn.Close()
			ctlLn.Close()
			return nil, err
		}
	}
	go func() { s.errc <- s.http[0].Serve(proxyLn) }()
	go func() { s.errc <- s.http[1].Serve(ctlLn) }()
	return s, nil
}

// renew puts a new 1Key made by build in the place of the current one, if any.
// If that fails, the current one is opened again.
func (s *server) renew(ctx context.Context, replace bool, onAsk func(), build func(onekey.Options) (*onekey.Service, error)) (*onekey.Service, error) {
	released := false
	n, err := build(onekey.Options{Logger: s.lg, Replace: replace, Release: func() error {
		old := s.svc.Load()
		if old == nil {
			return nil
		}
		if !old.Locked() {
			return onekey.ErrAlreadyInitialized
		}
		released = true
		return old.Close()
	}})
	if err == nil {
		cfg, cerr := onekey.LoadConfig(s.dir)
		if cerr != nil {
			cfg = s.cfg
		}
		cfg.ProxyPort = s.cfg.ProxyPort // the one in use now
		cfg.LastBackup, cfg.LastBackupSize = n.RestoredFrom(), 0
		if err = errors.Join(onekey.SaveConfig(s.dir, cfg), s.attach(n, onAsk)); err == nil {
			return n, nil
		}
		n.Close()
		released = true
	}
	if released {
		if again, oerr := onekey.Open(ctx, s.dir, onekey.Options{Logger: s.lg}); oerr == nil && s.attach(again, onAsk) == nil {
			s.ctl.SetService(again)
		} else {
			s.svc.Store(nil) // closed; there is nothing to let go of any more
			onekey.RemoveRunInfo(s.dir)
			s.ctl.SetDamaged()
		}
	}
	return nil, err
}

// lockWhenIdle locks the app after the time chosen in Settings without use.
func (s *server) lockWhenIdle(ctx context.Context) {
	t := time.NewTicker(idleCheck)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			svc := s.svc.Load()
			if svc == nil || svc.Locked() {
				continue
			}
			cfg, err := onekey.LoadConfig(s.dir)
			if err != nil {
				cfg = onekey.Config{} // unreadable: the default
			}
			svc.LockIfIdle(ctx, idleLimit(cfg.LockAfter()))
		}
	}
}

// quit ends the app, as the user asked in its window.
func (s *server) quit() { s.once.Do(func() { close(s.ended) }) }

// staysOpen reports whether 1Key goes on without its window: it is unlocked,
// and the user did not choose to end it with the window.
func (s *server) staysOpen() bool {
	svc := s.svc.Load()
	if svc == nil || svc.Locked() {
		return false
	}
	cfg, err := onekey.LoadConfig(s.dir)
	return err == nil && cfg.LockMinutes >= 0
}

func (s *server) close() {
	if svc := s.svc.Load(); svc != nil {
		svc.Lock()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for _, h := range s.http {
		_ = h.Shutdown(ctx)
	}
	if !s.pages.close() {
		s.lg.Warn(leftFolder)
	}
	if svc := s.svc.Load(); svc != nil {
		_ = svc.Close()
		onekey.RemoveRunInfo(s.dir)
	}
}

const leftFolder = "a temporary window folder is in use by another program; 1Key deletes it when it next starts"

// installTag keeps the window folders of separate data folders apart.
func installTag() string {
	dir, _ := dataDir()
	h := sha256.Sum256([]byte(strings.ToLower(dir)))
	return hex.EncodeToString(h[:4])
}

func windowDir(kind string) (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", errors.New("could not find a folder for the browser window")
	}
	return filepath.Join(base, "1key", kind+"-"+installTag()+"-"+onekey.RandomToken()[:12]), nil
}

// removeOldWindows deletes window folders left by a crash. They hold no
// saved keys or logins. Only our own folder names are touched, and only when
// no other 1Key is running.
func removeOldWindows() {
	base, err := os.UserCacheDir()
	if err != nil {
		return
	}
	for _, kind := range []string{"app", "sites"} {
		old, _ := filepath.Glob(filepath.Join(base, "1key", kind+"-"+installTag()+"-????????????"))
		for _, d := range old {
			_ = os.RemoveAll(d)
		}
	}
}

// pageHost runs the private browser for website sign-ins, only while needed.
type pageHost struct {
	mu    sync.Mutex
	b     *browser.Browser
	ended []*browser.Browser // ended by themselves; close waits for their folders
	pages int                // open now
}

func (h *pageHost) open(ctx context.Context) (*browser.Page, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.b != nil {
		select {
		case <-h.b.Done():
			h.ended = append(h.ended, h.b)
			h.b = nil
		default:
		}
	}
	if h.b == nil {
		dir, err := windowDir("sites")
		if err != nil {
			return nil, err
		}
		o := browser.Options{ProfileDir: dir}
		applyBrowserHooks(&o)
		if h.b, err = browser.Launch(o); err != nil {
			h.b = nil
			return nil, err
		}
	}
	p, err := h.b.NewPage(ctx)
	if err != nil {
		return nil, err
	}
	h.pages++
	go func() {
		select {
		case <-p.Ended():
		case <-p.Gone():
		}
		h.mu.Lock()
		h.pages--
		h.mu.Unlock()
		time.Sleep(20 * time.Second) // it is often needed again at once
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.pages == 0 && h.b != nil {
			h.b.Close()
			h.b = nil
		}
	}()
	return p, nil
}

// close ends the browser and reports whether every folder is gone.
func (h *pageHost) close() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.b != nil {
		h.ended = append(h.ended, h.b)
		h.b = nil
	}
	gone := true
	for _, b := range h.ended {
		gone = b.Close() && gone
	}
	h.ended = nil
	return gone
}

func cmdApp(ctx context.Context) error {
	dir, err := dataDir()
	if err != nil {
		return err
	}
	if ri, ok := onekey.ReadRunInfo(dir); ok {
		if cl, err := onekey.NewClient(ri); err == nil && cl.Ping(ctx) {
			var r struct {
				OK bool `json:"ok"`
			}
			letForward()
			if cl.Do(ctx, http.MethodPost, "show", nil, &r) == nil && r.OK {
				return nil // already open: its window comes to the front
			}
			return errors.New("1Key is already running in a terminal (`1key run`). Close it there first, or use `1key dashboard`")
		}
		onekey.RemoveRunInfo(dir)
	}
	if err := onekey.SettleReplace(dir); err != nil {
		return err
	}
	cfg, err := onekey.LoadConfig(dir)
	if err != nil {
		return err
	}
	lg, _ := logx.New(stderr, logx.Options{Level: logx.LevelWarn})
	svc, err := onekey.Open(ctx, dir, onekey.Options{Logger: lg})
	damaged := errors.Is(err, onekey.ErrDamaged)
	if err != nil && !damaged && !errors.Is(err, onekey.ErrNotInitialized) {
		return err
	}
	win := &appWindow{gone: make(chan struct{}, 1)}
	bring := func() { _ = win.show() }
	s, err := newServer(dir, cfg, lg, svc, bring, bring, func(s *server) {
		win.srv = s
		if damaged {
			s.ctl.SetDamaged()
		}
	})
	if err != nil {
		if svc != nil {
			svc.Close()
		} else if errors.Is(err, onekey.ErrPortTaken) {
			return errors.New("1Key is already open, or another program uses its port. Look for the 1Key window. If there is none, open a terminal in the folder of 1key.exe and run: 1key port 4778")
		}
		return err
	}
	defer s.close()
	removeOldWindows()
	if err := win.show(); err != nil {
		return err
	}
	defer func() { // both browsers at once: each can take a while
		pages := make(chan bool)
		go func() { pages <- s.pages.close() }()
		window := win.end()
		if !<-pages || !window {
			lg.Warn(leftFolder)
		}
	}()
	fmt.Fprintln(stdout, "1Key is open in its own window. It stays ready after you close the window; to end it, use Quit in Settings or its icon in the system tray.")
	hideConsole()
	go s.lockWhenIdle(ctx)
	// The passphrase is asked once: while 1Key is unlocked it goes on without
	// its window, until the computer restarts, unless the user chose
	// otherwise. A locked one has nothing to do and ends with its window.
	t := time.NewTicker(idleCheck)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-s.ended:
			return nil
		case <-s.errc:
			return errors.New("1Key stopped unexpectedly")
		case <-win.gone:
		case <-t.C:
		}
		if !win.open() && !s.staysOpen() {
			return nil
		}
	}
}
