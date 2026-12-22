//go:build windows

package store

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"
)

const (
	lockfileFailImmediately = 0x00000001
	lockfileExclusiveLock   = 0x00000002
	errorSharingViolation   = syscall.Errno(32)
	errorLockViolation      = syscall.Errno(33)
)

type overlapped struct {
	Internal     uintptr
	InternalHigh uintptr
	Offset       uint32
	OffsetHigh   uint32
	HEvent       uintptr
}

var (
	kernel32DLL    = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx = kernel32DLL.NewProc("LockFileEx")
	procUnlockEx   = kernel32DLL.NewProc("UnlockFileEx")
)

// acquireProcessLock takes a non-blocking exclusive lock on the first byte of
// lockPath using LockFileEx. The lock file is opened with
// FILE_FLAG_OPEN_REPARSE_POINT and rejected if it is a symlink/reparse point.
// Failure due to contention returns ErrStoreLocked; other lock failures return
// ErrStoreIO (both fail closed).
func acquireProcessLock(lockPath string) (*processLock, error) {
	f, err := openLockFile(lockPath)
	if err != nil {
		return nil, err
	}
	if err := secureFilePermissions(f); err != nil {
		_ = f.Close()
		return nil, err
	}

	h := syscall.Handle(f.Fd())
	var ol overlapped
	r1, _, callErr := procLockFileEx.Call(
		uintptr(h),
		uintptr(lockfileExclusiveLock|lockfileFailImmediately),
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&ol)),
	)
	if r1 == 0 {
		_ = f.Close()
		if errors.Is(callErr, errorLockViolation) || errors.Is(callErr, errorSharingViolation) {
			return nil, fmt.Errorf("%w: %v", ErrStoreLocked, callErr)
		}
		if callErr == nil {
			callErr = errors.New("LockFileEx failed")
		}
		return nil, fmt.Errorf("%w: acquire process lock: %v", ErrStoreIO, callErr)
	}

	return &processLock{release: func() error {
		var unlockOL overlapped
		r1, _, callErr := procUnlockEx.Call(uintptr(h), 0, 1, 0, uintptr(unsafe.Pointer(&unlockOL)))
		if r1 == 0 {
			if callErr == nil {
				callErr = errors.New("UnlockFileEx failed")
			}
			return callErr
		}
		return f.Close()
	}}, nil
}
