package main

import (
	"syscall"
	"testing"
)

// hold keeps a file open the way a virus scanner may: it cannot be replaced
// until the returned func is called.
func hold(t *testing.T, path string) func() {
	p, _ := syscall.UTF16PtrFromString(path)
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ, syscall.FILE_SHARE_READ, nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	return func() { _ = syscall.CloseHandle(h) }
}
