//go:build unix

package store

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func openFDNoFollow(path string, flags int, mode uint32) (int, error) {
	fd, err := syscall.Open(path, flags|syscall.O_NOFOLLOW, mode)
	if err != nil {
		switch {
		case errors.Is(err, syscall.ELOOP):
			return -1, fmt.Errorf("%w: refusing symlinked path", ErrInvalidConfig)
		case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
			return -1, fmt.Errorf("%w: %v", ErrStoreReadOnly, err)
		default:
			// Wrap the OS error so callers can classify os.ErrNotExist (for
			// example an absent WAL file) while still failing closed as
			// ErrStoreIO for every other open failure.
			return -1, fmt.Errorf("%w: open file: %w", ErrStoreIO, err)
		}
	}
	syscall.CloseOnExec(fd)
	return fd, nil
}

func openExistingFileNoFollow(path string) (*os.File, error) {
	fd, err := openFDNoFollow(path, syscall.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	info, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: stat opened file: %v", ErrStoreIO, statErr)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%w: path is not a regular file", ErrInvalidConfig)
	}
	return f, nil
}

// openReadOnlyFileNoFollow opens an existing regular file read-only without
// following symlinks. It is used for read-only validation (WAL and identity
// re-checks).
func openReadOnlyFileNoFollow(path string) (*os.File, error) {
	fd, err := openFDNoFollow(path, syscall.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	info, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: stat opened file: %v", ErrStoreIO, statErr)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%w: path is not a regular file", ErrInvalidConfig)
	}
	return f, nil
}

func openLockFile(path string) (*os.File, error) {
	fd, err := openFDNoFollow(path, syscall.O_RDWR|syscall.O_CREAT, 0o600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	info, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: stat lock file: %v", ErrStoreIO, statErr)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%w: lock path is not a regular file", ErrStoreIO)
	}
	return f, nil
}
