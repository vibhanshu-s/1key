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
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"1api.local/core/internal/browser"
	"1api.local/core/internal/gateway"
	"1api.local/core/internal/logx"
	"1api.local/core/internal/onekey"
)

// openPatience is how long a start waits for another 1Key to end.
const openPatience = 30 * time.Second

// server is everything `1key run` and the app share.
type server struct {
	dir   string
	cfg   onekey.Config
	port  int // of the proxy; not cfg.ProxyPort while that is taken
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
	next  atomic.Pointer[string] // the program to start when this one has ended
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
	opts := gateway.ProxyOptions{Resolver: svc, Logger: s.lg, Port: s.port}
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
	forgetWaiting()
	s.proxy.Store(p)
	s.agent.Store(ap)
	s.svc.Store(svc)
	return nil
}

// newServer listens and starts serving. svc is nil until 1Key is set up.
func newServer(dir string, cfg onekey.Config, lg *logx.Logger, svc *onekey.Service, onAsk, show func(), ready func(*server)) (*server, error) {
	proxyLn, port, err := onekey.ListenNear(cfg.ProxyPort)
	if err != nil {
		return nil, err
	}
	ctlLn, err := onekey.ListenLoopback("127.0.0.1:0")
	if err != nil {
		proxyLn.Close()
		return nil, err
	}
	private, socket, err := onekey.ListenPrivate(dir)
	if err != nil {
		proxyLn.Close()
		ctlLn.Close()
		return nil, err
	}
	s := &server{dir: dir, cfg: cfg, port: port, lg: lg, errc: make(chan error, 3), ended: make(chan struct{})}
	token := onekey.RandomToken()
	s.ctl = onekey.NewControlServer(svc, port, token)
	s.ctl.SetPort(ctlLn.Addr().(*net.TCPAddr).Port)
	s.ri = onekey.RunInfo{PID: os.Getpid(), ProxyAddr: proxyLn.Addr().String(), ControlAddr: ctlLn.Addr().String(), ControlToken: token, ControlSocket: socket}
	exe := agentProgram
	if exe == "" {
		exe = selfPath()
	}
	starter, picker := startProject, pickFolder
	if !desktop || runtime.GOOS != "windows" {
		starter, picker = nil, nil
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
		StartProject: starter, PickFolder: picker,
		Copy: copyPrivately, Holds: clipboardHolds,
		BackupDir: backupDir, ShowBackups: showFolder,
		Updates: newUpdater(), Restart: func(exe string) { s.next.Store(&exe); s.quit() },
		Show: show, Quit: func() { noteQuit(); s.quit() }, Home: userHome, AgentProxy: lateProxy(&s.agent), Terminal: !desktop,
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
			if private != nil {
				private.Close()
			}
			return nil, err
		}
	}
	go func() { s.errc <- s.http[0].Serve(proxyLn) }()
	go func() { s.errc <- s.http[1].Serve(ctlLn) }()
	if private != nil {
		go func() { s.errc <- s.http[1].Serve(private) }()
	}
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
		cfg.ProxyPort = s.cfg.ProxyPort // the replaced 1Key's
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
	forgetWaiting()
	if svc := s.svc.Load(); svc != nil {
		onekey.RemoveRunInfo(s.dir) // while the data is still ours alone
		_ = svc.Close()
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

// agentProgram is the 1Key that agents start, once the app has chosen it.
var agentProgram string

func selfPath() string {
	if exe, err := os.Executable(); err == nil {
		return exe
	}
	return "1key"
}

// copyDir is where 1Key keeps the copy that agents start.
func copyDir() (string, error) {
	base, err := os.UserCacheDir()
	return filepath.Join(base, "Programs", "1Key"), err
}

func sameFile(a, b string) bool {
	x, err1 := os.Stat(a)
	y, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(x, y)
}

// newUpdater returns nil where 1Key cannot update itself.
func newUpdater() *onekey.Updater {
	dir, name, ok := updateTo()
	if !ok {
		return nil
	}
	u := onekey.NewUpdater(dir, name, updateKey(), runHidden)
	if u != nil {
		applyUpdateHooks(u)
	}
	return u
}

// chooseAgentProgram keeps a copy for the agents where programs of this user
// belong. Without one they start this file, as long as it stays here.
func chooseAgentProgram(lg *logx.Logger) {
	agentProgram = selfPath()
	if runtime.GOOS != "windows" {
		return
	}
	dir, err := copyDir()
	if err == nil {
		var to string
		if to, err = onekey.KeepCopy(dir, agentProgram); err == nil {
			agentProgram = to
		}
	}
	if err != nil {
		lg.Warn("onekey.agent_copy_failed", logx.Any("details", map[string]any{"error": err.Error()}))
	}
}

// repairAgents keeps connected agents working after 1Key's file was moved or
// replaced. A failure is no reason not to open: the Agents page shows it.
func repairAgents(lg *logx.Logger) {
	home, err := userHome()
	if err == nil {
		err = onekey.RepairAgents(home, agentProgram, selfPath())
	}
	if err != nil {
		lg.Warn("onekey.client_repair_failed", logx.Any("details", map[string]any{"error": err.Error()}))
	}
}

// waitingDir holds run.json while 1Key waits for its setup: until then there
// may be no data folder to keep it in.
func waitingDir() (string, error) {
	base, err := os.UserCacheDir()
	return filepath.Join(base, "1key", "waiting-"+installTag()), err
}

func noteWaiting(ri onekey.RunInfo) error {
	d, err := waitingDir()
	if err == nil {
		err = os.MkdirAll(d, 0o700)
	}
	if err != nil {
		return err
	}
	return onekey.WriteRunInfo(d, ri)
}

func forgetWaiting() {
	if d, err := waitingDir(); err == nil {
		onekey.RemoveRunInfo(d)
		_ = os.Remove(d) // only if empty
	}
}

// showRunning brings the window of a 1Key that is already open to the front.
func showRunning(ctx context.Context, dir string) (bool, error) {
	dirs := []string{dir}
	if d, err := waitingDir(); err == nil {
		dirs = append(dirs, d)
	}
	for _, d := range dirs {
		ri, ok := onekey.ReadRunInfo(d)
		if !ok {
			continue
		}
		cl, err := onekey.NewClient(ri)
		if err != nil || !cl.Ping(ctx) {
			continue // left by a crash, or just ending
		}
		var r struct {
			OK bool `json:"ok"`
		}
		letForward()
		if cl.Do(ctx, http.MethodPost, "show", nil, &r) == nil && r.OK {
			return true, nil
		}
		if !desktop {
			return false, fmt.Errorf("1Key is already open in another terminal (process %d). Go there, or answer an agent from here with `1key allow`", ri.PID)
		}
		return false, errors.New("1Key is already running in a terminal (`1key run`). Close it there first, or use `1key dashboard`")
	}
	return false, nil
}

// openOrShow opens the data in dir, or shows the 1Key that has it open. One
// that is just starting or ending does not answer: it is given time.
func openOrShow(ctx context.Context, dir string, lg *logx.Logger) (*onekey.Service, bool, error) {
	for end := time.Now().Add(openPatience); ; {
		if shown, err := showRunning(ctx, dir); shown || err != nil {
			return nil, shown, err
		}
		if err := onekey.SettleReplace(dir); err != nil {
			return nil, false, err
		}
		svc, err := onekey.Open(ctx, dir, onekey.Options{Logger: lg})
		if !errors.Is(err, onekey.ErrInUse) || time.Now().After(end) {
			return svc, false, err
		}
		select {
		case <-ctx.Done():
			return nil, false, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func cmdApp(ctx context.Context) error {
	dir, err := dataDir()
	if err != nil {
		return err
	}
	// The file the user opened may be older than the copy 1Key has updated.
	if to, err := copyDir(); err == nil && desktop {
		if exe, ok := onekey.NewerCopy(to, updateKey()); ok && !sameFile(exe, selfPath()) && launchApp(exe) == nil {
			return nil
		}
	}
	forgetQuit()
	lg, _ := logx.New(stderr, logx.Options{Level: logx.LevelWarn})
	if desktop {
		if err := replaceOlder(ctx, dir); err != nil {
			return err
		}
	}
	svc, shown, err := openOrShow(ctx, dir, lg)
	if shown {
		return nil
	}
	damaged := errors.Is(err, onekey.ErrDamaged)
	if err != nil && !damaged && !errors.Is(err, onekey.ErrNotInitialized) {
		return err
	}
	cfg, err := onekey.LoadConfig(dir)
	if err != nil {
		if svc != nil {
			svc.Close()
		}
		return err
	}
	chooseAgentProgram(lg)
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
		}
		return err
	}
	defer func() {
		s.close()
		if exe := s.next.Load(); exe != nil { // last: the new one needs what this one has let go of
			if err := launchApp(*exe); err != nil {
				lg.Warn("onekey.restart_failed", logx.Any("details", map[string]any{"error": err.Error()}))
				showProblem("1Key was updated, but could not open again by itself. Please open it.")
			}
		}
	}()
	if svc == nil {
		if err := noteWaiting(s.ri); err != nil {
			lg.Warn("onekey.waiting_note_failed", logx.Any("details", map[string]any{"error": err.Error()}))
		}
	}
	removeOldWindows()
	repairAgents(lg)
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
	go s.ctl.WatchUpdates(ctx, updateLook)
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
