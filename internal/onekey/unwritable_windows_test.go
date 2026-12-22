//go:build windows

package onekey

import (
	"syscall"
	"testing"
)

// makeUnwritable opens path without FILE_SHARE_DELETE so it can't be
// replaced by rename until the returned func closes it.
func makeUnwritable(t *testing.T, _ string, path string) func() {
	p, _ := syscall.UTF16PtrFromString(path)
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ, syscall.FILE_SHARE_READ, nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	return func() { _ = syscall.CloseHandle(h) }
}
