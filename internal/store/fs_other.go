//go:build !windows && !linux && !darwin

package store

import "fmt"

// checkFilesystem fails closed on platforms where filesystem type verification
// is not implemented for the MVP platform set.
func checkFilesystem(absPath string) error {
	_ = absPath
	return fmt.Errorf("%w: local filesystem verification is not implemented on this platform", ErrNetworkFilesystem)
}
