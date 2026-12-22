//go:build unix

package store

import (
	"fmt"
	"os"
	"syscall"
)

// secureFilePermissions enforces owner-only (0600) permissions through the
// opened file handle, so chmod never follows a symlink swapped in at the path.
func secureFilePermissions(f *os.File) error {
	if err := f.Chmod(0o600); err != nil {
		return fmt.Errorf("%w: set owner-only permissions: %v", ErrStoreIO, err)
	}
	return nil
}

// verifyDataDirPermissions requires the data directory to be owned by the
// current user and not group- or world-writable on POSIX systems.
func verifyDataDirPermissions(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("%w: stat data directory: %v", ErrStoreIO, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: data directory path is not a directory", ErrInvalidConfig)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%w: data directory ownership unavailable", ErrStoreIO)
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%w: data directory %q is not owned by current user", ErrInvalidConfig, dir)
	}
	if perm := info.Mode().Perm(); perm&0o022 != 0 {
		return fmt.Errorf("%w: data directory %q must not be group/world-writable (mode %04o)", ErrInvalidConfig, dir, perm)
	}
	return nil
}
