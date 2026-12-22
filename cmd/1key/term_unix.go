//go:build linux || darwin

package main

import (
	"os"
	"syscall"
	"unsafe"
)

func getTermios(fd uintptr) (*syscall.Termios, bool) {
	var t syscall.Termios
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, ioctlGet, uintptr(unsafe.Pointer(&t)))
	return &t, e == 0
}

func isTerminal(f *os.File) bool {
	_, ok := getTermios(f.Fd())
	return ok
}

// withEchoOff runs fn with terminal echo disabled on f.
func withEchoOff(f *os.File, fn func() error) error {
	fd := f.Fd()
	old, ok := getTermios(fd)
	if !ok {
		return fn()
	}
	nt := *old
	nt.Lflag &^= syscall.ECHO
	nt.Lflag |= syscall.ICANON | syscall.ISIG
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, fd, ioctlSet, uintptr(unsafe.Pointer(&nt)))
	defer syscall.Syscall(syscall.SYS_IOCTL, fd, ioctlSet, uintptr(unsafe.Pointer(old)))
	return fn()
}
