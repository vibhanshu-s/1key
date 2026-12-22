//go:build darwin

package store

import (
	"fmt"
	"syscall"
)

// checkFilesystem refuses network filesystems (nfs/smb/afp/webdav) using
// statfs on the database path or its nearest existing ancestor. A missing
// local path is classified as ErrStoreIO (the directory check fails later);
// unverifiable filesystem types fail closed as ErrNetworkFilesystem.
func checkFilesystem(absPath string) error {
	if looksLikeUNCPath(absPath) {
		return fmt.Errorf("%w: doubled-slash/network path rejected", ErrNetworkFilesystem)
	}
	target, err := nearestExistingAncestor(absPath)
	if err != nil {
		return fmt.Errorf("%w: locate existing path for filesystem check: %v", ErrStoreIO, err)
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(target, &st); err != nil {
		return classifyFilesystemProbeError(err)
	}
	fsType := cStringInt8(st.Fstypename[:])
	if fsType == "" {
		return fmt.Errorf("%w: empty filesystem type, cannot verify local filesystem", ErrNetworkFilesystem)
	}
	if isNetworkFSType(fsType) {
		return fmt.Errorf("%w: path is on %s filesystem", ErrNetworkFilesystem, fsType)
	}
	return nil
}

func cStringInt8(b []int8) string {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c == 0 {
			break
		}
		out = append(out, byte(c))
	}
	return string(out)
}
