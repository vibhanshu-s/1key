//go:build !windows && !linux && !darwin

package store

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestUnsupportedPlatformCheckFilesystemFailsClosed(t *testing.T) {
	err := checkFilesystem(filepath.Join(t.TempDir(), "1api.db"))
	if err == nil || !errors.Is(err, ErrNetworkFilesystem) {
		t.Fatalf("checkFilesystem on unsupported platform = %v, want ErrNetworkFilesystem", err)
	}
}
