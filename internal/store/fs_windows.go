//go:build windows

package store

import (
	"fmt"
	"path/filepath"
	"syscall"
	"unsafe"
)

const driveRemote = 4

var procGetDriveTypeW = syscall.NewLazyDLL("kernel32.dll").NewProc("GetDriveTypeW")

// checkFilesystem refuses UNC paths, mapped network drives (DRIVE_REMOTE) and
// drives whose type cannot be determined (fail closed).
func checkFilesystem(absPath string) error {
	if looksLikeUNCPath(absPath) {
		return fmt.Errorf("%w: UNC/network path rejected", ErrNetworkFilesystem)
	}
	volume := filepath.VolumeName(absPath)
	if volume == "" {
		return fmt.Errorf("%w: cannot determine volume for path", ErrInvalidConfig)
	}
	root, err := syscall.UTF16PtrFromString(volume + `\`)
	if err != nil {
		return fmt.Errorf("%w: encode volume root: %v", ErrInvalidConfig, err)
	}
	driveType, _, _ := procGetDriveTypeW.Call(uintptr(unsafe.Pointer(root)))
	switch driveType {
	case driveRemote:
		return fmt.Errorf("%w: volume %s is a remote network drive", ErrNetworkFilesystem, volume)
	case 0: // DRIVE_UNKNOWN: fail closed
		return fmt.Errorf("%w: volume %s filesystem type could not be verified", ErrNetworkFilesystem, volume)
	case 1: // DRIVE_NO_ROOT_DIR
		return fmt.Errorf("%w: volume %s has no root directory", ErrStoreIO, volume)
	default:
		return nil
	}
}
