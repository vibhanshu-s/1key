//go:build linux

package onekey

import (
	"errors"

	"golang.org/x/sys/unix"
)

// ProtectProcess makes this process non-dumpable: other non-root programs,
// including the same user's, cannot attach to it or read its memory, and no
// core dump is written.
func ProtectProcess() error {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return errors.New("1Key could not protect its memory from other programs, so it did not start")
	}
	return nil
}

// ProtectMCP is ProtectProcess for `1key mcp`. It can be closed too: 1Key does
// not have to look into it to know who is calling (private_linux.go).
func ProtectMCP() error { return ProtectProcess() }
