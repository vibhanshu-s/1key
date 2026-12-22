//go:build !windows

package onekey

import (
	"os"
)

// hardenDataPath sets owner-only permissions for 1Key's own data folder and
// its files (Unix modes are enforced already; this also repairs existing
// folders and files).
func hardenDataPath(path string, isDir bool) error {
	if isDir {
		return os.Chmod(path, 0o700)
	}
	return os.Chmod(path, 0o600)
}

// createSecureTemp creates an owner-only temporary file and applies the
// owner-only mode before any data is written.
func createSecureTemp(dir, pattern string, perm os.FileMode) (*os.File, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(perm); err != nil {
		name := f.Name()
		_ = f.Close()
		_ = os.Remove(name)
		return nil, err
	}
	return f, nil
}
