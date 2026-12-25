package main

import (
	"context"
	"errors"
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"1api.local/core/internal/browser"
	"1api.local/core/internal/onekey"
)

// launchApp opens 1Key's window as a program of its own.
func launchApp(exe string) error { return browser.StartApp(exe) }

func runHidden(ctx context.Context, exe string, args ...string) error {
	return browser.RunHidden(ctx, exe, args...)
}

// endOneKey ends another 1Key, and nothing that is not one.
func endOneKey(pid int) error {
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 32768)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return err
	}
	if !onekey.IsOneKey(windows.UTF16ToString(buf[:n])) {
		return errors.New("another program")
	}
	if err := windows.TerminateProcess(h, 0); err != nil {
		return err
	}
	if ev, err := windows.WaitForSingleObject(h, 10_000); err != nil || ev != windows.WAIT_OBJECT_0 {
		return errors.New("it does not end")
	}
	return nil
}

// askUser shows a question with Yes and No.
func askUser(msg string) bool {
	t, err1 := windows.UTF16PtrFromString("1Key")
	m, err2 := windows.UTF16PtrFromString(msg)
	if err1 != nil || err2 != nil {
		return false
	}
	got, err := windows.MessageBox(0, m, t, windows.MB_YESNO|windows.MB_ICONQUESTION|windows.MB_SETFOREGROUND)
	const yes = 6 // IDYES
	return err == nil && got == yes
}

// windowsSession is another text each time the user signs in to Windows. The
// time the computer has been on does not tell that: a normal shutdown of
// Windows does not set it back.
func windowsSession() string {
	var st struct { // TOKEN_STATISTICS
		TokenID, AuthenticationID        windows.LUID
		ExpirationTime                   int64
		TokenType, ImpersonationLevel    uint32
		DynamicCharged, DynamicAvailable uint32
		GroupCount, PrivilegeCount       uint32
		ModifiedID                       windows.LUID
	}
	var n uint32
	if err := windows.GetTokenInformation(windows.GetCurrentProcessToken(), windows.TokenStatistics, (*byte)(unsafe.Pointer(&st)), uint32(unsafe.Sizeof(st)), &n); err != nil {
		return "unknown"
	}
	// The numbers begin again when the computer restarts, so the day it did counts too.
	boot := time.Now().Add(-windows.DurationSinceBoot()).UTC().Format("2006-01-02")
	return fmt.Sprintf("%x-%x %s", st.AuthenticationID.HighPart, st.AuthenticationID.LowPart, boot)
}

// updateTo is the program that an update replaces: the copy for agents.
func updateTo() (dir, name string, ok bool) {
	dir, err := copyDir()
	return dir, "1key.exe", err == nil && desktop
}

// The menu's own command is for Linux.
func installTo() (string, bool)    { return "", false }
func installCopy() (string, error) { return "", errors.New("not on this system") }
