//go:build windows

package store

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

const fileFlagOpenReparsePoint = 0x00200000

func openWindowsNoFollow(path string, disposition, access uint32) (*os.File, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, fmt.Errorf("%w: encode path: %v", ErrInvalidConfig, err)
	}
	h, err := syscall.CreateFile(
		p,
		access,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil,
		disposition,
		syscall.FILE_ATTRIBUTE_NORMAL|fileFlagOpenReparsePoint,
		0,
	)
	if err != nil {
		if errors.Is(err, syscall.ERROR_ACCESS_DENIED) {
			return nil, fmt.Errorf("%w: %v", ErrStoreReadOnly, err)
		}
		// Wrap the OS error so callers can classify os.ErrNotExist (for
		// example an absent WAL file) while still failing closed as ErrStoreIO
		// for every other open failure.
		return nil, fmt.Errorf("%w: open file: %w", ErrStoreIO, err)
	}
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &info); err != nil {
		_ = syscall.CloseHandle(h)
		return nil, fmt.Errorf("%w: inspect file handle: %v", ErrStoreIO, err)
	}
	if info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = syscall.CloseHandle(h)
		return nil, fmt.Errorf("%w: refusing symlink/reparse-point path", ErrInvalidConfig)
	}
	if info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = syscall.CloseHandle(h)
		return nil, fmt.Errorf("%w: path is a directory", ErrInvalidConfig)
	}
	return os.NewFile(uintptr(h), path), nil
}

func openExistingFileNoFollow(path string) (*os.File, error) {
	return openWindowsNoFollow(path, syscall.OPEN_EXISTING, syscall.GENERIC_READ|syscall.GENERIC_WRITE)
}

// openReadOnlyFileNoFollow opens an existing regular file read-only without
// following symlinks/reparse points. It is used for read-only validation
// (WAL and identity re-checks) and shares delete access so a concurrent path
// replacement can be detected by the post-open path/file identity check.
func openReadOnlyFileNoFollow(path string) (*os.File, error) {
	return openWindowsNoFollow(path, syscall.OPEN_EXISTING, syscall.GENERIC_READ)
}

func openLockFile(path string) (*os.File, error) {
	return openWindowsNoFollow(path, syscall.OPEN_ALWAYS, syscall.GENERIC_READ|syscall.GENERIC_WRITE)
}
