package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"1api.local/core/internal/browser"
	"1api.local/core/internal/logx"
	"1api.local/core/internal/onekey"
)

// The test program is also the frame the app starts.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && (os.Args[1] == "window" || os.Args[1] == "pick-folder") {
		os.Exit(run(os.Args[1:]))
	}
	if len(os.Args) > 2 && os.Args[1] == "console-check" {
		dir, _ := os.Getwd()
		fmt.Println("hello")
		_ = os.WriteFile(os.Args[2], []byte(fmt.Sprint(isTerminal(os.Stdin), " ", dir, " ", os.Args[3])), 0o600)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func usr(name string, a ...uintptr) uintptr {
	r, _, _ := windows.NewLazySystemDLL("user32.dll").NewProc(name).Call(a...)
	return r
}

func ownerOf(h uintptr) int {
	pid := new(uint32)
	usr("GetWindowThreadProcessId", h, uintptr(unsafe.Pointer(pid)))
	return int(*pid)
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if f() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("never happened: " + what)
}

// hiddenDesktop moves this test, and the windows it opens, out of sight.
func hiddenDesktop(t *testing.T) {
	t.Helper()
	runtime.LockOSThread() // and never unlocked: its desktop is not the user's
	name := fmt.Sprintf("1key-test-%d-%d", os.Getpid(), time.Now().UnixNano())
	desk := usr("CreateDesktopW", uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(name))), 0, 0, 0, windows.GENERIC_ALL, 0)
	if desk == 0 || usr("SetThreadDesktop", desk) == 0 {
		t.Skip("no second desktop here")
	}
	browser.TestDesktop = name
	t.Cleanup(func() { browser.TestDesktop = "" })
}

// The folder window of Windows, in its own process: cancelled, then answered.
func TestPickFolder(t *testing.T) {
	hiddenDesktop(t)
	const command, ok, cancel = 0x111, 1, 2
	for _, press := range []uintptr{cancel, ok} {
		type result struct {
			dir string
			err error
		}
		done := make(chan result, 1)
		go func() { d, err := pickFolder(); done <- result{d, err} }()
		var dlg uintptr
		eventually(t, "the folder window", func() bool {
			dlg = usr("FindWindowExW", 0, 0, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("#32770"))), 0)
			return dlg != 0 && usr("IsWindowVisible", dlg) != 0
		})
		if ownerOf(dlg) == os.Getpid() {
			t.Fatal("the folder window is in the process with the keys")
		}
		time.Sleep(500 * time.Millisecond)
		usr("PostMessageW", dlg, command, press, 0)
		select {
		case r := <-done:
			if r.err != nil || (press == cancel) != (r.dir == "") {
				t.Fatalf("button %d: %q %v", press, r.dir, r.err)
			}
			if _, err := os.Stat(r.dir); press == ok && err != nil {
				t.Fatal(err)
			}
		case <-time.After(15 * time.Second):
			t.Fatal("no answer")
		}
	}
}

// A project gets a real console of its own, in its folder.
func TestStartConsole(t *testing.T) {
	hiddenDesktop(t)
	dir, out := t.TempDir(), filepath.Join(t.TempDir(), "out")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := browser.StartConsole(exe, []string{"console-check", out, `a "b" c`}, dir, "test", false, nil); err != nil {
		t.Fatal(err)
	}
	var b []byte
	eventually(t, "the program ran", func() bool { b, _ = os.ReadFile(out); return len(b) > 0 })
	if string(b) != "true "+dir+` a "b" c` {
		t.Fatalf("%s", b)
	}
}

// The real window in its real frame, on a desktop nobody sees.
func TestWindowFrame(t *testing.T) {
	if browser.Find() == "" {
		t.Skip("no Chromium browser installed")
	}
	hiddenDesktop(t)

	home := filepath.Join(t.TempDir(), "home")
	t.Setenv("ONEKEY_HOME", home)
	t.Setenv("LOCALAPPDATA", t.TempDir())
	_ = os.MkdirAll(home, 0o700)
	lg, _ := logx.New(io.Discard, logx.Options{Level: logx.LevelWarn})
	win := &appWindow{gone: make(chan struct{}, 1)}
	s, err := newServer(home, onekey.Config{ProxyPort: freePort(t)}, lg, nil, func() {}, func() {}, func(s *server) { win.srv = s })
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	old := tuneWindow
	tuneWindow = func(*browser.Options) {}
	defer func() { tuneWindow = old }()
	defer win.end()
	if err := win.show(); err != nil {
		t.Fatal(err)
	}
	if !win.framed {
		t.Fatal("the window is not in the frame")
	}
	cls := func(s string) uintptr { return uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(s))) }
	fr := usr("FindWindowExW", 0, 0, cls("1KeyFrame"), 0)
	page := usr("FindWindowExW", fr, 0, cls("Chrome_WidgetWin_1"), 0)
	if fr == 0 || page == 0 || ownerOf(fr) != win.f.Pid() || ownerOf(page) != win.b.Pid() {
		t.Fatalf("frame %x of %d, page %x of %d", fr, ownerOf(fr), page, ownerOf(page))
	}
	visible := func() bool { return usr("IsWindowVisible", page) != 0 }
	eventually(t, "shown", visible)

	aff := new(uint32)
	if usr("GetWindowDisplayAffinity", fr, uintptr(unsafe.Pointer(aff))); *aff != 0x11 {
		t.Errorf("not left out of screenshots: %#x", *aff)
	}
	for h := usr("FindWindowExW", 0, 0, 0, 0); h != 0; h = usr("FindWindowExW", 0, h, 0, 0) {
		if ownerOf(h) == os.Getpid() {
			t.Error("the process with the keys owns a window")
		}
	}
	assertMemoryProtected(t, win.f.Pid())
	ph, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION, false, uint32(win.f.Pid()))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(ph)
	flags := new(uint32)
	kernel32.NewProc("GetProcessMitigationPolicy").Call(uintptr(ph), 8, uintptr(unsafe.Pointer(flags)), 4)
	if *flags&1 == 0 {
		t.Error("other programs can load code into the frame")
	}

	eval := func(js string) string {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		out, err := win.w.Eval(ctx, js)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	// The page fills the frame below the title bar; nothing of the browser's own shows.
	// (This program does not know about scaling, so Windows tells it sizes at 100 %.)
	var r [4]int32
	usr("GetClientRect", fr, uintptr(unsafe.Pointer(&r)))
	near := func(a, b int32) bool { return a-b <= 1 && b-a <= 1 }
	var w, h, outer int32
	eventually(t, "page fills the frame", func() bool {
		_, _ = fmt.Sscan(eval("[innerWidth,innerHeight,outerHeight].join(' ')"), &w, &h, &outer)
		return near(w, r[2]) && near(h, r[3]-36) && outer == h
	})
	if !near(w, 480) || !near(h, 740) {
		t.Errorf("starts at %d x %d", w, h)
	}
	// Keys reach the passphrase field.
	eval(`document.querySelector("#setup-form [name=passphrase]").focus()`)
	for _, c := range "amber" {
		usr("PostMessageW", page, 0x102, uintptr(c), 0)
	}
	eventually(t, "typed", func() bool { return eval(`document.querySelector("#setup-form [name=passphrase]").value`) == "amber" })

	click := func(part uintptr) { usr("PostMessageW", fr, 0xA1, part, 0); usr("PostMessageW", fr, 0xA2, part, 0) }
	click(8) // minimise: to the tray, still running
	eventually(t, "minimised", func() bool { return !visible() })
	if !win.open() {
		t.Fatal("minimising closed it")
	}
	if usr("IsIconic", fr) != 0 {
		t.Error("it went to the taskbar")
	}
	if err := win.show(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "back", visible)
	if v := eval(`document.querySelector("#setup-form [name=passphrase]").value`); v != "amber" {
		t.Errorf("what was typed is gone: %q", v)
	}

	// Taken out of the frame, the browser's window could be photographed.
	// Windows refuses that, whatever the new parent. (It also refuses programs
	// with other scaling, which must not be the reason here.)
	usr("SetThreadDpiAwarenessContext", ^uintptr(3))
	mine := usr("CreateWindowExW", 0x08000080, cls("Static"), cls("other"), 0x90000000, 0, 0, 300, 300, 0, 0, 0, 0)
	for _, to := range []uintptr{0, usr("GetDesktopWindow"), mine} {
		if usr("SetParent", page, to) != 0 || usr("GetAncestor", page, 1) != fr {
			t.Errorf("another program took the browser's window out of the frame")
		}
	}
	if control := usr("CreateWindowExW", 0x08000080, cls("Static"), 0, 0x90000000, 0, 0, 9, 9, 0, 0, 0, 0); mine == 0 || usr("SetParent", control, mine) == 0 {
		t.Error("control: SetParent does not work here at all")
	}
	usr("DestroyWindow", mine)

	fp := win.f
	click(20) // close
	eventually(t, "closed", func() bool { return !win.open() })
	select {
	case <-fp.Done():
		t.Error("the tray icon went with the window")
	default:
	}
	if err := win.show(); err != nil || !win.framed || win.f != fp {
		t.Fatalf("again: %v", err)
	}
}
