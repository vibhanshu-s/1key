//go:build unix

package audit

import (
	"errors"
	"os"
	"syscall"
)

func openKeyFileNoFollow(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		switch {
		case errors.Is(err, syscall.ENOENT):
			return nil, ErrProviderNotFound
		case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
			return nil, ErrProviderDenied
		default:
			return nil, ErrProviderFailed
		}
	}
	f := os.NewFile(uintptr(fd), path)
	info, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		return nil, ErrProviderFailed
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, ErrProviderFailed
	}
	return f, nil
}

func secureKeyFilePermissions(f *os.File) error {
	if err := f.Chmod(0o600); err != nil {
		return ErrProviderFailed
	}
	return nil
}

// verifyKeyFilePermissions checks owner/mode 0600 through the opened file
// handle (f.Stat/fstat, no path re-open) so a wrapped-ROOT item with loosened
// permissions fails closed on load.
func verifyKeyFilePermissions(f *os.File) error {
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return ErrProviderFailed
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return ErrProviderFailed
	}
	if info.Mode().Perm() != 0o600 {
		return ErrProviderFailed
	}
	return nil
}

func verifyKeyDirPermissions(dir string) error {
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return ErrProviderFailed
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return ErrProviderFailed
	}
	if info.Mode().Perm()&0o077 != 0 {
		return ErrProviderFailed
	}
	return nil
}

func syncKeyDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return ErrProviderFailed
	}
	defer f.Close()
	if err := f.Sync(); err != nil {
		return ErrProviderFailed
	}
	return nil
}
