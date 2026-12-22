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

// ProtectMCP is ProtectProcess for `1key mcp`. Here it does nothing: Linux also
// hides the sockets of a non-dumpable process (/proc/<pid>/fd) from other
// programs, 1Key itself included, so 1Key could not tell which program is
// calling and would refuse every agent. `1key mcp` never holds a saved key or
// the passphrase (docs/LINUX.md says what this leaves open).
func ProtectMCP() error { return nil }
