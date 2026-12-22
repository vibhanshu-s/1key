package frame

import (
	"bufio"
	"os"
	"runtime"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Should another program ever get the browser's window out of the frame, it is
// hidden at once and the app told to close it.
func TestWindowOutsideFrameIsHidden(t *testing.T) {
	runtime.LockOSThread() // and never unlocked: its desktop is not the user's
	desk := user("CreateDesktopW", text("1key-frame-test"), 0, 0, 0, windows.GENERIC_ALL, 0)
	if desk == 0 || user("SetThreadDesktop", desk) == 0 {
		t.Skip("no second desktop here")
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	u.out = w
	said := bufio.NewReader(r)
	if err := u.create(); err != nil {
		t.Fatal(err)
	}
	type class struct {
		size, style           uint32
		proc                  uintptr
		extra, wndExtra       int32
		inst, icon, cur, back uintptr
		menu, name            uintptr
		small                 uintptr
	}
	c := class{proc: user32.NewProc("DefWindowProcW").Addr(), name: text("Chrome_WidgetWin_1")}
	c.size = uint32(unsafe.Sizeof(c))
	user("RegisterClassExW", uintptr(unsafe.Pointer(&c)))
	page := user("CreateWindowExW", 0, text("Chrome_WidgetWin_1"), 0, wsPopup|wsVisible, 0, 0, 100, 100, 0, 0, 0, 0)

	if u.take(windows.GetCurrentProcessId() + 1) {
		t.Fatal("took the window of another process")
	}
	if !u.take(windows.GetCurrentProcessId()) {
		t.Fatal("not taken")
	}
	u.show()
	u.watch()
	if u.page != page || user("IsWindowVisible", page) == 0 {
		t.Fatal("hidden without a reason")
	}
	user("SetParent", page, 0)
	u.watch()
	for i := 0; i < 100 && user("IsWindowVisible", page) != 0; i++ { // hiding is a message to its owner, here this thread
		var m winMsg
		for user("PeekMessageW", uintptr(unsafe.Pointer(&m)), 0, 0, 0, 1) != 0 {
			user("DispatchMessageW", uintptr(unsafe.Pointer(&m)))
		}
		time.Sleep(10 * time.Millisecond)
	}
	if a, b := user("IsWindowVisible", page), user("IsWindowVisible", u.hwnd); a != 0 || b != 0 {
		t.Errorf("still on the screen: page %d, frame %d", a, b)
	}
	if l, _ := said.ReadString('\n'); l != `{"do":"lost"}`+"\n" {
		t.Errorf("said %q", l)
	}
	u.tray(2)
}

// Run by hand, it does nothing.
func TestFrameNeedsItsPipes(t *testing.T) {
	for _, a := range [][]string{nil, {"1", "2"}, {"x", "y"}, {"4", "8"}} {
		if Main(a) == nil {
			t.Errorf("%v: ran", a)
		}
	}
}
