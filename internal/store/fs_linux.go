//go:build linux

package store

import (
	"fmt"
	"os"
)

// checkFilesystem refuses paths on network filesystems using
// /proc/self/mountinfo; if the mount table cannot be read it fails closed.
func checkFilesystem(absPath string) error {
	if looksLikeUNCPath(absPath) {
		return fmt.Errorf("%w: doubled-slash/network path rejected", ErrNetworkFilesystem)
	}
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return fmt.Errorf("%w: cannot verify filesystem type (mount table unavailable): %v", ErrNetworkFilesystem, err)
	}
	defer f.Close()

	fsType, ok := parseLinuxMountInfo(f, absPath)
	if !ok {
		return fmt.Errorf("%w: cannot determine mount point for path", ErrNetworkFilesystem)
	}
	if isNetworkFSType(fsType) {
		return fmt.Errorf("%w: path is on %s filesystem", ErrNetworkFilesystem, fsType)
	}
	return nil
}
