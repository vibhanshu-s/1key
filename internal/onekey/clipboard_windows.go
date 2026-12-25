package onekey

import (
	"errors"
	"runtime"
	"slices"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	clipUser   = windows.NewLazySystemDLL("user32.dll")
	clipKernel = windows.NewLazySystemDLL("kernel32.dll")
)

const clipText = 13 // CF_UNICODETEXT

var errClipboard = errors.New("Windows did not give access to the clipboard. Try again")

// withClipboard runs f with the clipboard open. Another program may have it
// open for a moment.
func withClipboard(f func() error) error {
	runtime.LockOSThread() // it belongs to a thread
	defer runtime.UnlockOSThread()
	for try := 0; ; try++ {
		if r, _, _ := clipUser.NewProc("OpenClipboard").Call(0); r != 0 {
			break
		}
		if try == 20 {
			return errClipboard
		}
		time.Sleep(25 * time.Millisecond)
	}
	defer clipUser.NewProc("CloseClipboard").Call()
	return f()
}

func setClip(format uintptr, data []byte) error {
	h, _, _ := clipKernel.NewProc("GlobalAlloc").Call(0x42, uintptr(len(data))) // movable, zeroed
	if h == 0 {
		return errClipboard
	}
	p, _, _ := clipKernel.NewProc("GlobalLock").Call(h)
	if p == 0 {
		clipKernel.NewProc("GlobalFree").Call(h)
		return errClipboard
	}
	copy(unsafe.Slice((*byte)(*(*unsafe.Pointer)(unsafe.Pointer(&p))), len(data)), data)
	clipKernel.NewProc("GlobalUnlock").Call(h)
	if r, _, _ := clipUser.NewProc("SetClipboardData").Call(format, h); r == 0 {
		clipKernel.NewProc("GlobalFree").Call(h)
		return errClipboard
	}
	return nil // the memory now belongs to Windows
}

// CopyPrivately puts text into the clipboard so that Windows keeps it out of
// the clipboard history and off the user's other devices, and takes it out
// again after a while, unless something else was copied since.
func CopyPrivately(text string, keep time.Duration) error {
	u, err := windows.UTF16FromString(text)
	if err != nil {
		return errClipboard
	}
	err = withClipboard(func() error {
		if r, _, _ := clipUser.NewProc("EmptyClipboard").Call(); r == 0 {
			return errClipboard
		}
		// The marks come first: nobody should find the text without them.
		for _, name := range []string{"ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"} {
			n, _ := windows.UTF16PtrFromString(name)
			f, _, _ := clipUser.NewProc("RegisterClipboardFormatW").Call(uintptr(unsafe.Pointer(n)))
			if f == 0 {
				return errClipboard
			}
			if err := setClip(f, make([]byte, 4)); err != nil { // a zero: no
				return err
			}
		}
		return setClip(clipText, unsafe.Slice((*byte)(unsafe.Pointer(&u[0])), len(u)*2))
	})
	if err != nil {
		return err
	}
	time.AfterFunc(keep, func() { _, _ = ClipboardHolds(text, true) })
	return nil
}

// ClipboardHolds reports whether exactly text is in the clipboard now and,
// with clear, empties it then.
func ClipboardHolds(text string, clear bool) (bool, error) {
	u, err := windows.UTF16FromString(text)
	if err != nil || text == "" {
		return false, nil
	}
	holds := false
	err = withClipboard(func() error {
		h, _, _ := clipUser.NewProc("GetClipboardData").Call(clipText)
		if h == 0 {
			return nil // no text
		}
		size, _, _ := clipKernel.NewProc("GlobalSize").Call(h)
		p, _, _ := clipKernel.NewProc("GlobalLock").Call(h)
		if p == 0 {
			return errClipboard
		}
		have := unsafe.Slice((*uint16)(*(*unsafe.Pointer)(unsafe.Pointer(&p))), size/2)
		holds = len(have) >= len(u) && slices.Equal(have[:len(u)], u) // with the final zero
		clipKernel.NewProc("GlobalUnlock").Call(h)
		if holds && clear {
			if r, _, _ := clipUser.NewProc("EmptyClipboard").Call(); r == 0 {
				return errClipboard
			}
		}
		return nil
	})
	return holds, err
}
