//go:build unix

package store

import (
	"errors"
	"fmt"
	"syscall"
)

// acquireProcessLock takes a non-blocking exclusive flock on lockPath.
// Failure due to contention returns ErrStoreLocked; other lock failures return
// ErrStoreIO (both fail closed). The lock file is opened without following
// symlinks (O_NOFOLLOW) and permissions are applied through the handle.
func acquireProcessLock(lockPath string) (*processLock, error) {
	f, err := openLockFile(lockPath)
	if err != nil {
		return nil, err
	}
	if err := secureFilePermissions(f); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, fmt.Errorf("%w: %v", ErrStoreLocked, err)
		}
		return nil, fmt.Errorf("%w: acquire process lock: %v", ErrStoreIO, err)
	}
	return &processLock{release: func() error {
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_UN); err != nil {
			return err
		}
		return f.Close()
	}}, nil
}
