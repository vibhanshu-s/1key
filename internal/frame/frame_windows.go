package frame

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"runtime"
	"strconv"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"1api.local/core/internal/browser"
)

// Start runs exe as the frame. on gets each event, one at a time.
func Start(exe string, on func(event string)) (*Frame, error) {
	p, r, w, err := browser.StartPrivate(exe, func(in, out uintptr) []string {
		return []string{"window", strconv.FormatUint(uint64(in), 10), strconv.FormatUint(uint64(out), 10)}
	}, false, false)
	if err != nil {
		return nil, errFrame
	}
	go func() { _ = p.Wait() }()
	f := newFrame(r, w, p.Pid(), p.Kill, on)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := f.await(ctx, saysReady); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

var (
	user32 = windows.NewLazySystemDLL("user32.dll")
	gdi32  = windows.NewLazySystemDLL("gdi32.dll")
	shell  = windows.NewLazySystemDLL("shell32.dll")
	dwm    = windows.NewLazySystemDLL("dwmapi.dll")
	kernel = windows.NewLazySystemDLL("kernel32.dll")
)

// The directive keeps what an argument points to where it is, and alive, until
// Windows is done with it.
//
//go:uintptrescapes
func call(d *windows.LazyDLL, name string, a ...uintptr) uintptr {
	r, _, _ := d.NewProc(name).Call(a...)
	return r
}

//go:uintptrescapes
func user(name string, a ...uintptr) uintptr { return call(user32, name, a...) }

var texts = map[string]*uint16{} // kept for good: Windows may look at them later

func text(s string) uintptr {
	if texts[s] == nil {
		texts[s], _ = windows.UTF16PtrFromString(s)
	}
	return uintptr(unsafe.Pointer(texts[s]))
}

// at reads a message's parameter as the address of a T.
func at[T any](param *uintptr) *T { return *(**T)(unsafe.Pointer(param)) }

const (
	wmDestroy, wmActivate, wmSetFocus, wmPaint, wmClose, wmEraseBkgnd   = 0x02, 0x06, 0x07, 0x0F, 0x10, 0x14
	wmGetMinMax, wmNCCalcSize, wmNCHitTest, wmNCPaint, wmNCActivate     = 0x24, 0x83, 0x84, 0x85, 0x86
	wmNCMouseMove, wmNCLDown, wmNCLUp, wmNCLDbl, wmNCMouseLeave         = 0xA0, 0xA1, 0xA2, 0xA3, 0x2A2
	wmSysCommand, wmTimer, wmSize, wmDpiChanged, wmContextMenu, wmLUp   = 0x112, 0x113, 0x05, 0x2E0, 0x7B, 0x202
	wmApp, wmTray, ninSelect, ninKeySelect                              = 0x8000, 0x8001, 0x400, 0x401
	htClient, htCaption, htMin, htClose, htTop, htTopLeft, htTopRight   = 1, 2, 8, 20, 12, 13, 14
	wsChild, wsVisible, wsClipChildren, wsPopup, wsThick, wsMin, wsMenu = 0x40000000, 0x10000000, 0x02000000, 0x80000000, 0x40000, 0x20000, 0x80000
	swHide, swShowNA, swRestore                                         = 0, 8, 9
	swpNoSize, swpNoMove, swpNoZ, swpNoActivate, swpFrame, swpAsync     = 1, 2, 4, 0x10, 0x20, 0x4000
	excludeFromCapture                                                  = 0x11
	gwlStyle                                                            = ^uintptr(15)
	watchTimer, watchEvery                                              = 1, 100
	barHeight                                                           = 36 // at 100 %
	startWidth, startHeight, minWidth, minHeight                        = 480, 740, 380, 480
)

type rect struct{ l, t, r, b int32 }
type point struct{ x, y int32 }
type winMsg struct {
	hwnd uintptr
	msg  uint32
	w, l uintptr
	time uint32
	pt   point
	priv uint32
}

// ui is the frame's state, used only by the thread that owns the window.
type ui struct {
	hwnd, page  uintptr // the frame, and the browser's window in it
	pid         uint32
	hot, held   int // the button under the mouse, and the one pressed: htMin, htClose or 0
	active      bool
	locked      bool
	told        bool // where the window went
	icon, small uintptr
	taskbar     uint32 // Explorer started again
	placed      bool

	mu    sync.Mutex
	inbox []message
	out   *os.File
}

var u ui

func (u *ui) say(what string) {
	b, _ := json.Marshal(message{Do: what})
	_, _ = u.out.Write(append(b, '\n'))
}

// keepForeignCodeOut lets only Microsoft-signed code into this process from
// now on. A window without it could be made to load any program's DLL.
func keepForeignCodeOut() error {
	const signature, imageLoad, extensionPoints = 8, 10, 6
	set := func(policy uintptr, flags uint32) bool {
		return call(kernel, "SetProcessMitigationPolicy", policy, uintptr(unsafe.Pointer(&flags)), 4) != 0
	}
	set(extensionPoints, 1)
	set(imageLoad, 1|2) // nothing from the network or a low-rights program
	if !set(signature, 1) {
		return errors.New("the 1Key window could not be protected")
	}
	return nil
}

// Main runs the frame until the app closes its pipe. args are the pipe ends.
func Main(args []string) error {
	bad := errors.New("this command is used by 1Key itself")
	if len(args) != 2 {
		return bad
	}
	var hs [2]windows.Handle
	for i, a := range args {
		n, err := strconv.ParseUint(a, 10, 32)
		if err != nil {
			return bad
		}
		hs[i] = windows.Handle(n)
		if t, err := windows.GetFileType(hs[i]); err != nil || t != windows.FILE_TYPE_PIPE {
			return bad
		}
	}
	runtime.LockOSThread()
	for _, d := range []*windows.LazyDLL{user32, gdi32, shell, dwm} {
		if err := d.Load(); err != nil {
			return err
		}
	}
	if err := keepForeignCodeOut(); err != nil {
		return err
	}
	in := os.NewFile(uintptr(hs[0]), "in")
	u.out = os.NewFile(uintptr(hs[1]), "out")
	user("SetProcessDpiAwarenessContext", ^uintptr(3)) // per monitor, version 2
	if err := u.create(); err != nil {
		return err
	}
	go func() {
		sc := bufio.NewScanner(in)
		for sc.Scan() {
			var m message
			if json.Unmarshal(sc.Bytes(), &m) == nil {
				u.mu.Lock()
				u.inbox = append(u.inbox, m)
				u.mu.Unlock()
				user("PostMessageW", u.hwnd, wmApp, 0, 0)
			}
		}
		u.tray(2)  // the icon would stay until the mouse passes over it
		os.Exit(0) // 1Key has gone
	}()
	u.say(saysReady)
	var m winMsg
	for int32(user("GetMessageW", uintptr(unsafe.Pointer(&m)), 0, 0, 0)) > 0 {
		if m.msg == wmTimer && m.l != 0 {
			continue // a timer with an address to run: never one of ours
		}
		user("TranslateMessage", uintptr(unsafe.Pointer(&m)))
		user("DispatchMessageW", uintptr(unsafe.Pointer(&m)))
	}
	return nil
}

func (u *ui) dpi() int32 {
	if d := int32(user("GetDpiForWindow", u.hwnd)); d > 0 {
		return d
	}
	return 96
}

func (u *ui) px(n int32) int32 { return n * u.dpi() / 96 }

func (u *ui) create() error {
	inst := call(kernel, "GetModuleHandleW", 0)
	u.icon, u.small = loadIcon(inst, 32), loadIcon(inst, 16)
	type class struct {
		size, style           uint32
		proc                  uintptr
		extra, wndExtra       int32
		inst, icon, cur, back uintptr
		menu, name            uintptr
		small                 uintptr
	}
	back := call(gdi32, "CreateSolidBrush", uintptr(colorRef(bar)))
	c := class{proc: windows.NewCallback(proc), inst: inst, icon: u.icon, small: u.small, cur: user("LoadCursorW", 0, 32512), back: back, name: text("1KeyFrame")}
	c.size = uint32(unsafe.Sizeof(c))
	user("RegisterClassExW", uintptr(unsafe.Pointer(&c)))
	u.taskbar = uint32(user("RegisterWindowMessageW", text("TaskbarCreated")))
	u.hwnd = user("CreateWindowExW", 0x40000 /* in the taskbar */, text("1KeyFrame"), text("1Key"), wsPopup|wsThick|wsMin|wsMenu|wsClipChildren, 0, 0, 100, 100, 0, 0, inst, 0)
	if u.hwnd == 0 {
		return errors.New("the 1Key window could not be made")
	}
	for attr, v := range map[uintptr]uint32{20: 1, 33: 2, 34: colorRef(barLine)} { // dark frame, round corners, colour of the edge; older Windows ignores them
		call(dwm, "DwmSetWindowAttribute", u.hwnd, attr, uintptr(unsafe.Pointer(&v)), 4)
	}
	if user("SetWindowDisplayAffinity", u.hwnd, excludeFromCapture) == 0 {
		return errors.New("Windows cannot keep this window out of screenshots")
	}
	u.locked = true
	u.tray(0)
	return nil
}

func loadIcon(inst uintptr, size int32) uintptr {
	n := uintptr(size * int32(user("GetDpiForSystem")) / 96)
	for id := uintptr(1); id < 10; id++ {
		if h := user("LoadImageW", inst, id, 1, n, n, 0); h != 0 {
			return h
		}
	}
	return user("LoadIconW", 0, 32512)
}

func proc(hwnd uintptr, msg uint32, w, l uintptr) uintptr {
	if u.hwnd == 0 || hwnd != u.hwnd {
		return user("DefWindowProcW", hwnd, uintptr(msg), w, l)
	}
	switch msg {
	case wmApp:
		u.mu.Lock()
		in := u.inbox
		u.inbox = nil
		u.mu.Unlock()
		for _, m := range in {
			u.do(m)
		}
		return 0
	case wmTray:
		switch uint32(l) & 0xFFFF {
		case ninSelect, ninKeySelect:
			u.want(Open)
		case wmContextMenu:
			u.menu(int32(int16(w)), int32(int16(w>>16)))
		}
		return 0
	case u.taskbar:
		u.tray(0)
		return 0
	case wmTimer:
		if w == watchTimer {
			u.watch()
		}
		return 0
	case wmNCCalcSize:
		if w != 0 { // the ordinary borders to drag, but no title bar of Windows
			r := at[rect](&l)
			top := r.t
			res := user("DefWindowProcW", hwnd, uintptr(msg), w, l)
			r.t = top
			return res
		}
	case wmNCHitTest:
		return u.hit(int32(int16(l)), int32(int16(l>>16)), w, l)
	case wmNCMouseMove:
		u.hover(int(w))
	case wmNCMouseLeave:
		u.held = 0
		u.hover(0)
	case wmNCLDown:
		if w == htMin || w == htClose {
			u.held = int(w)
			u.paint()
			return 0
		}
	case wmNCLUp:
		held := u.held
		u.held = 0
		u.paint()
		if held != 0 {
			if held == int(w) {
				u.press(held)
			}
			return 0
		}
	case wmNCLDbl:
		return 0
	case wmSysCommand:
		if w&0xFFF0 == 0xF020 { // minimise, from anywhere
			u.press(htMin)
			return 0
		}
	case wmClose:
		u.press(htClose)
		return 0
	case wmActivate:
		u.active = w&0xFFFF != 0
		u.paint()
		if u.active {
			u.focus()
		}
		return 0
	case wmSetFocus:
		u.focus()
		return 0
	case wmSize:
		u.fit()
	case wmDpiChanged:
		r := at[rect](&l)
		user("SetWindowPos", hwnd, 0, uintptr(r.l), uintptr(r.t), uintptr(r.r-r.l), uintptr(r.b-r.t), swpNoZ|swpNoActivate)
		u.fit()
		return 0
	case wmGetMinMax:
		type minMax struct{ res, maxSize, maxPos, minTrack, maxTrack point }
		at[minMax](&l).minTrack = point{u.px(minWidth), u.px(minHeight)}
		return 0
	case wmPaint:
		type paintStruct struct {
			dc    uintptr
			erase int32
			r     rect
			rest  [40]byte
		}
		var ps paintStruct
		dc := user("BeginPaint", hwnd, uintptr(unsafe.Pointer(&ps)))
		u.draw(dc)
		user("EndPaint", hwnd, uintptr(unsafe.Pointer(&ps)))
		return 0
	}
	return user("DefWindowProcW", hwnd, uintptr(msg), w, l)
}

func (u *ui) do(m message) {
	switch m.Do {
	case doTake:
		if u.take(m.PID) {
			u.say(saysTaken)
		} else {
			u.say(saysFailed)
		}
	case doShow:
		u.show()
	case doHide:
		u.away()
		u.page = 0
	case doState:
		u.locked = m.Locked
		u.tray(1)
	}
}

func (u *ui) want(what string) { u.say(what) }

func (u *ui) press(button int) {
	u.hot = 0
	u.away()
	if button == htClose {
		u.want(Closed)
		return
	}
	if !u.told {
		u.told = true
		u.note("1Key is still here", "Click this icon to open it again.")
	}
}

// away puts the window out of sight; the tray icon stays.
func (u *ui) away() {
	user("KillTimer", u.hwnd, watchTimer)
	user("ShowWindow", u.hwnd, swHide)
}

// take finds the browser's window and puts it into the frame, unseen.
func (u *ui) take(pid uint32) bool {
	var found uintptr
	for i := 0; i < 100 && found == 0; i++ {
		for h := user("FindWindowExW", 0, 0, text("Chrome_WidgetWin_1"), 0); h != 0; h = user("FindWindowExW", 0, h, text("Chrome_WidgetWin_1"), 0) {
			var owner uint32
			user("GetWindowThreadProcessId", h, uintptr(unsafe.Pointer(&owner)))
			if owner == pid && user("IsWindowVisible", h) != 0 && user("GetWindow", h, 4) == 0 {
				found = h
				break
			}
		}
		if found == 0 {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if found == 0 {
		return false
	}
	if !u.placed {
		u.place()
	}
	user("ShowWindow", found, swHide)
	const own = wsPopup | 0xCF0000 // its title bar and borders
	user("SetWindowLongPtrW", found, gwlStyle, user("GetWindowLongPtrW", found, gwlStyle)&^own|wsChild)
	user("SetParent", found, u.hwnd)
	if user("GetAncestor", found, 1) != u.hwnd {
		return false
	}
	u.page, u.pid = found, pid
	u.fit()
	user("ShowWindow", found, swShowNA)
	return true
}

// place chooses the middle of the screen the mouse is on, once.
func (u *ui) place() {
	u.placed = true
	var p point
	user("GetCursorPos", uintptr(unsafe.Pointer(&p)))
	mon := user("MonitorFromPoint", *(*uintptr)(unsafe.Pointer(&p)), 2)
	info := struct {
		size       uint32
		full, work rect
		flags      uint32
	}{size: 40}
	if user("GetMonitorInfoW", mon, uintptr(unsafe.Pointer(&info))) == 0 {
		return
	}
	at := info.work
	user("SetWindowPos", u.hwnd, 0, uintptr(at.l), uintptr(at.t), 0, 0, swpNoSize|swpNoZ|swpNoActivate) // now its scale is known
	user("SetWindowPos", u.hwnd, 0, 0, 0, 500, 500, swpNoMove|swpNoZ|swpNoActivate|swpFrame)
	var out, in rect // the difference is its borders
	user("GetWindowRect", u.hwnd, uintptr(unsafe.Pointer(&out)))
	user("GetClientRect", u.hwnd, uintptr(unsafe.Pointer(&in)))
	w := min(u.px(startWidth)+(out.r-out.l)-in.r, at.r-at.l)
	h := min(u.px(startHeight+barHeight)+(out.b-out.t)-in.b, at.b-at.t)
	user("SetWindowPos", u.hwnd, 0, uintptr(at.l+(at.r-at.l-w)/2), uintptr(at.t+(at.b-at.t-h)/2), uintptr(w), uintptr(h), swpNoZ|swpNoActivate|swpFrame)
}

// fit lays the page out below the title bar.
func (u *ui) fit() {
	if u.page == 0 {
		return
	}
	var r rect
	user("GetClientRect", u.hwnd, uintptr(unsafe.Pointer(&r)))
	bar := u.px(barHeight)
	user("SetWindowPos", u.page, 0, 0, uintptr(bar), uintptr(r.r), uintptr(max(0, r.b-bar)), swpNoZ|swpNoActivate|swpAsync|swpFrame)
}

func (u *ui) show() {
	if u.page == 0 {
		return
	}
	u.fit()
	user("SetTimer", u.hwnd, watchTimer, watchEvery, 0)
	user("ShowWindow", u.hwnd, swRestore)
	if user("SetForegroundWindow", u.hwnd) == 0 {
		// Windows lets no program push itself in front of what the user is
		// typing into. It is put on top, without the keyboard.
		for _, z := range []uintptr{^uintptr(0), ^uintptr(1)} {
			user("SetWindowPos", u.hwnd, z, 0, 0, 0, 0, swpNoMove|swpNoSize|swpNoActivate)
		}
	}
	u.focus()
}

func (u *ui) focus() {
	if u.page != 0 && u.active {
		user("SetFocus", u.page)
	}
}

// watch: another program can take the browser's window out of the frame, and
// could then take pictures of it.
func (u *ui) watch() {
	if u.page == 0 {
		return
	}
	var protection uint32
	user("GetWindowDisplayAffinity", u.hwnd, uintptr(unsafe.Pointer(&protection)))
	if user("GetAncestor", u.page, 1) == u.hwnd && protection == excludeFromCapture {
		return
	}
	if user("IsWindow", u.page) != 0 {
		user("ShowWindowAsync", u.page, swHide)
		u.want(Lost)
	}
	u.away()
	u.page = 0
}

// hit names the part of the window under the mouse.
func (u *ui) hit(x, y int32, w, l uintptr) uintptr {
	if r := user("DefWindowProcW", u.hwnd, wmNCHitTest, w, l); r != htClient {
		return r
	}
	var r rect
	user("GetWindowRect", u.hwnd, uintptr(unsafe.Pointer(&r)))
	p := point{x, y}
	user("ScreenToClient", u.hwnd, uintptr(unsafe.Pointer(&p)))
	var c rect
	user("GetClientRect", u.hwnd, uintptr(unsafe.Pointer(&c)))
	if p.y >= u.px(barHeight) {
		return htClient
	}
	b := u.px(buttonWidth)
	switch {
	case p.x >= c.r-b:
		return htClose
	case p.x >= c.r-2*b:
		return htMin
	case p.y < u.px(6) && p.x < u.px(10):
		return htTopLeft
	case p.y < u.px(6):
		return htTop
	}
	return htCaption
}

func (u *ui) hover(over int) {
	if over != htMin && over != htClose {
		over = 0
	}
	if over != 0 {
		track := struct {
			size, flags uint32
			hwnd        uintptr
			hover       uint32
		}{flags: 0x12, hwnd: u.hwnd} // leaving the title bar
		track.size = uint32(unsafe.Sizeof(track))
		user("TrackMouseEvent", uintptr(unsafe.Pointer(&track)))
	}
	if over != u.hot {
		u.hot = over
		u.paint()
	}
}

func (u *ui) paint() {
	r := rect{0, 0, 1 << 20, u.px(barHeight)}
	user("InvalidateRect", u.hwnd, uintptr(unsafe.Pointer(&r)), 0)
	user("UpdateWindow", u.hwnd)
}
