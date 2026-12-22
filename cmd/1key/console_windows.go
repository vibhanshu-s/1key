//go:build windows

package main

import (
	"unsafe"

	"golang.org/x/sys/windows"

	"1api.local/core/internal/browser"
	"1api.local/core/internal/onekey"
)

var (
	kernel32             = windows.NewLazySystemDLL("kernel32.dll")
	procConsoleProcesses = kernel32.NewProc("GetConsoleProcessList")
	procFreeConsole      = kernel32.NewProc("FreeConsole")
)

// ownConsole reports whether this console window exists only for us, which
// means 1Key was started by a double-click and not from a terminal.
func ownConsole() bool {
	var ids [2]uint32
	n, _, _ := procConsoleProcesses.Call(uintptr(unsafe.Pointer(&ids[0])), 2)
	return n == 1
}

func hideConsole() {
	if ownConsole() {
		procFreeConsole.Call()
	}
}

// showProblem tells the user when there is no terminal to print to.
func showProblem(msg string) {
	if !ownConsole() {
		return
	}
	t, err1 := windows.UTF16PtrFromString("1Key")
	m, err2 := windows.UTF16PtrFromString(msg)
	if err1 == nil && err2 == nil {
		_, _ = windows.MessageBox(0, m, t, windows.MB_ICONWARNING|windows.MB_SETFOREGROUND)
	}
}

// prepareBrowserProtection must run before onekey.ProtectProcess.
func prepareBrowserProtection() error {
	sd, err := onekey.ChildDescriptor()
	if err != nil {
		return err
	}
	return browser.PrepareChildren(sd)
}

// letForward lets the 1Key that is already running bring its window to the
// front: Windows allows that only to the program the user has just started.
func letForward() {
	const anyProgram = ^uintptr(0)
	windows.NewLazySystemDLL("user32.dll").NewProc("AllowSetForegroundWindow").Call(anyProgram)
}
