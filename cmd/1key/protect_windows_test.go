//go:build windows

package main

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// assertMemoryProtected acts as another program run by the same user.
func assertMemoryProtected(t *testing.T, pid int) {
	t.Helper()
	// Control: the same check does succeed on an ordinary process.
	if h, err := windows.OpenProcess(windows.PROCESS_VM_READ, false, windows.GetCurrentProcessId()); err != nil {
		t.Fatalf("control check failed: %v", err)
	} else {
		windows.CloseHandle(h)
	}
	for name, right := range map[string]uint32{
		"read memory": windows.PROCESS_VM_READ, "write memory": windows.PROCESS_VM_WRITE, "inject thread": windows.PROCESS_CREATE_THREAD,
		"copy handles": windows.PROCESS_DUP_HANDLE, "fake child": windows.PROCESS_CREATE_PROCESS,
		"change permissions": windows.WRITE_DAC, "take ownership": windows.WRITE_OWNER,
	} {
		if h, err := windows.OpenProcess(right, false, uint32(pid)); err == nil {
			windows.CloseHandle(h)
			t.Errorf("another program can: %s", name)
		}
	}
	// Ordinary tools must still be able to stop 1Key.
	if h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_INFORMATION|windows.SYNCHRONIZE, false, uint32(pid)); err != nil {
		t.Errorf("1Key cannot be stopped normally: %v", err)
	} else {
		windows.CloseHandle(h)
	}
	// Only code signed by Microsoft may come in.
	if h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION, false, uint32(pid)); err != nil {
		t.Error(err)
	} else {
		var flags uint32
		r, _, err := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessMitigationPolicy").Call(uintptr(h), 8, uintptr(unsafe.Pointer(&flags)), 4)
		if r == 0 || flags&1 == 0 {
			t.Errorf("another program can bring its own code in: %x %v", flags, err)
		}
		windows.CloseHandle(h)
	}
	// The security token could otherwise be used to loosen future threads.
	ph, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(ph)
	for name, right := range map[string]uint32{
		"change thread default": windows.TOKEN_ADJUST_DEFAULT, "copy token": windows.TOKEN_DUPLICATE, "impersonate": windows.TOKEN_IMPERSONATE,
		"change privileges": windows.TOKEN_ADJUST_PRIVILEGES, "change token permissions": windows.WRITE_DAC, "take token": windows.WRITE_OWNER,
	} {
		var tok windows.Token
		if err := windows.OpenProcessToken(ph, right, &tok); err == nil {
			tok.Close()
			t.Errorf("another program can: %s", name)
		}
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(snap)
	te := windows.ThreadEntry32{Size: uint32(unsafe.Sizeof(windows.ThreadEntry32{}))}
	n := 0
	for err = windows.Thread32First(snap, &te); err == nil; err = windows.Thread32Next(snap, &te) {
		if te.OwnerProcessID != uint32(pid) {
			continue
		}
		n++
		for _, right := range []uint32{windows.THREAD_SET_CONTEXT, windows.THREAD_GET_CONTEXT, windows.THREAD_SUSPEND_RESUME, windows.WRITE_DAC} {
			if h, err := windows.OpenThread(right, false, te.ThreadID); err == nil {
				windows.CloseHandle(h)
				t.Errorf("another program can open thread %d with 0x%X", te.ThreadID, right)
			}
		}
	}
	if n == 0 {
		t.Error("no threads checked")
	}
}
