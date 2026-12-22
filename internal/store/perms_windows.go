//go:build windows

package store

import "os"

// secureFilePermissions is a no-op on Windows: POSIX mode bits do not map to
// owner-only ACLs. The data directory ACL is the deployment/operator
// responsibility; this limitation is documented in docs/STORE.md.
func secureFilePermissions(f *os.File) error {
	_ = f
	return nil
}

// verifyDataDirPermissions is a no-op on Windows for the same reason: owner
// and POSIX mode checks are unavailable; ACL verification is a documented
// residual responsibility of the deployment/operator.
func verifyDataDirPermissions(dir string) error {
	_ = dir
	return nil
}
