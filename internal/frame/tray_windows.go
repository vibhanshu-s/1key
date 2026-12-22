package frame

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

func (u *ui) draw(dc uintptr) {
	var r rect
	user("GetClientRect", u.hwnd, uintptr(unsafe.Pointer(&r)))
	w, h := int(r.r), int(u.px(barHeight))
	if w <= 0 {
		return
	}
	pix := drawBar(w, h, float64(u.dpi())/96, u.active, u.hot, u.held, htMin, htClose)
	head := struct {
		size            uint32
		w, h            int32
		planes, bits    uint16
		comp, img       uint32
		xp, yp          int32
		used, important uint32
	}{size: 40, w: int32(w), h: -int32(h), planes: 1, bits: 32}
	call(gdi32, "SetDIBitsToDevice", dc, 0, 0, uintptr(w), uintptr(h), 0, 0, 0, uintptr(h), uintptr(unsafe.Pointer(&pix[0])), uintptr(unsafe.Pointer(&head)), 0)
}

type trayData struct {
	size             uint32
	hwnd             uintptr
	id, flags, msg   uint32
	icon             uintptr
	tip              [128]uint16
	state, stateMask uint32
	info             [256]uint16
	version          uint32
	title            [64]uint16
	infoFlags        uint32
	guid             windows.GUID
	balloon          uintptr
}

func (u *ui) trayData() *trayData {
	d := &trayData{hwnd: u.hwnd, id: 1, flags: 1 | 2 | 4 | 0x80, msg: wmTray, icon: u.small, version: 4}
	d.size = uint32(unsafe.Sizeof(*d))
	tip := "1Key"
	if u.locked {
		tip = "1Key: locked"
	}
	t, _ := windows.UTF16FromString(tip)
	copy(d.tip[:], t)
	return d
}

// tray adds (0), changes (1) or removes (2) the icon.
func (u *ui) tray(what uintptr) {
	d := u.trayData()
	call(shell, "Shell_NotifyIconW", what, uintptr(unsafe.Pointer(d)))
	if what == 0 {
		call(shell, "Shell_NotifyIconW", 4, uintptr(unsafe.Pointer(d)))
	}
}

func (u *ui) note(title, body string) {
	d := u.trayData()
	d.flags |= 0x10
	t, _ := windows.UTF16FromString(title)
	b, _ := windows.UTF16FromString(body)
	copy(d.title[:], t)
	copy(d.info[:], b)
	d.infoFlags, d.balloon = 4|0x20, u.icon // our icon, large
	call(shell, "Shell_NotifyIconW", 1, uintptr(unsafe.Pointer(d)))
}

func (u *ui) menu(x, y int32) {
	m := user("CreatePopupMenu")
	defer user("DestroyMenu", m)
	grey := uintptr(0)
	if u.locked {
		grey = 1
	}
	user("AppendMenuW", m, 0, 1, text("Open 1Key"))
	user("AppendMenuW", m, grey, 2, text("Lock"))
	user("AppendMenuW", m, 0x800, 0, 0)
	user("AppendMenuW", m, 0, 3, text("Quit"))
	user("SetMenuDefaultItem", m, 1, 0)
	user("SetForegroundWindow", u.hwnd) // or the menu would not close by itself
	picked := user("TrackPopupMenu", m, 0x0100|0x0002|0x0020, uintptr(x), uintptr(y), 0, u.hwnd, 0)
	if what := map[uintptr]string{1: Open, 2: Lock, 3: Quit}[picked]; what != "" {
		u.want(what)
	}
}
