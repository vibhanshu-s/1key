//go:build !windows

package onekey

import (
	"os"
	"testing"
)

// makeUnwritable makes dir read-only so a temp file can't be created in it.
func makeUnwritable(t *testing.T, dir string, _ string) func() {
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	return func() { _ = os.Chmod(dir, 0o700) }
}
