//go:build windows

package main

import (
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

const enableEchoInput = 0x0004

var procSetConsoleMode = windows.NewLazySystemDLL("kernel32.dll").NewProc("SetConsoleMode")

func isTerminal(f *os.File) bool {
	var mode uint32
	return syscall.GetConsoleMode(syscall.Handle(f.Fd()), &mode) == nil
}

// withEchoOff runs fn with console echo disabled on f.
func withEchoOff(f *os.File, fn func() error) error {
	h := syscall.Handle(f.Fd())
	var mode uint32
	if err := syscall.GetConsoleMode(h, &mode); err != nil {
		return fn()
	}
	_, _, _ = procSetConsoleMode.Call(uintptr(h), uintptr(mode&^enableEchoInput))
	defer procSetConsoleMode.Call(uintptr(h), uintptr(mode))
	return fn()
}
