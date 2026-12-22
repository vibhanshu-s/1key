//go:build windows

package audit

import (
	"errors"
	"os"
	"syscall"
)

const keyFileFlagOpenReparsePoint = 0x00200000

func openKeyFileNoFollow(path string) (*os.File, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, ErrProviderFailed
	}
	h, err := syscall.CreateFile(
		p,
		syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ,
		nil,
		syscall.OPEN_EXISTING,
		syscall.FILE_ATTRIBUTE_NORMAL|keyFileFlagOpenReparsePoint,
		0,
	)
	if err != nil {
		switch {
		case errors.Is(err, syscall.ERROR_FILE_NOT_FOUND), errors.Is(err, syscall.ERROR_PATH_NOT_FOUND):
			return nil, ErrProviderNotFound
		case errors.Is(err, syscall.ERROR_ACCESS_DENIED):
			return nil, ErrProviderDenied
		default:
			return nil, ErrProviderFailed
		}
	}
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &info); err != nil {
		_ = syscall.CloseHandle(h)
		return nil, ErrProviderFailed
	}
	if info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = syscall.CloseHandle(h)
		return nil, ErrProviderFailed
	}
	return os.NewFile(uintptr(h), path), nil
}

// secureKeyFilePermissions is a no-op on Windows: POSIX mode bits do not map
// to owner-only ACLs. The key-items directory ACL is the deployment/operator
// responsibility (same documented limitation as internal/store).
func secureKeyFilePermissions(f *os.File) error {
	_ = f
	return nil
}

// verifyKeyDirPermissions is a no-op on Windows for the same documented ACL
// residual; the key-items directory is created with os.Mkdir (0755-ish mapping
// is not owner-only ACL enforcement).
func verifyKeyDirPermissions(dir string) error {
	_ = dir
	return nil
}

// verifyKeyFilePermissions is a no-op on Windows: POSIX owner/mode 0600 checks
// do not apply; owner-only ACL enforcement is the accepted Phase 1 residual
// tracked for T029.
func verifyKeyFilePermissions(f *os.File) error {
	_ = f
	return nil
}

// syncKeyDir is a no-op on Windows because stdlib directory fsync is not
// exposed; file data is still fsynced before atomic rename.
func syncKeyDir(dir string) error {
	_ = dir
	return nil
}
