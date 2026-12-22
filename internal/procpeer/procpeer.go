// Package procpeer answers one question for 1Key's strict mode: which local
// process opened this loopback TCP connection, and is that process the
// program `1key exec` launched (or one of its descendants)?
//
// It reads the operating system's own connection and process tables. It
// opens no network connection and changes nothing. Every failure is
// reported as an error and callers MUST treat it as "not allowed" (fail
// closed). Supported: Windows and Linux. Other systems return
// ErrUnsupported, and strict mode refuses to start there.
package procpeer

import (
	"errors"
	"net/netip"
)

// Proc identifies a process instance. Start is an opaque, OS-specific start
// timestamp; (PID, Start) together survive PID reuse.
type Proc struct {
	PID   int
	PPID  int
	Start uint64
}

var (
	// ErrUnsupported means this OS has no implementation (fail closed).
	ErrUnsupported = errors.New("process binding is not supported on this operating system")
	// ErrNotFound means no process could be tied to the connection or PID.
	ErrNotFound = errors.New("no matching process")
)

// MaxDepth bounds the ancestor walk.
const MaxDepth = 64

// OwnerOf returns the PID of the process owning the CLIENT end of a loopback
// TCP connection. client is the connection's remote address as the server
// sees it; server is the server's local address. Both must be loopback.
func OwnerOf(client, server netip.AddrPort) (int, error) {
	if !client.Addr().IsLoopback() || !server.Addr().IsLoopback() {
		return 0, ErrNotFound
	}
	return ownerOf(client.Addr().Unmap(), client.Port(), server.Addr().Unmap(), server.Port())
}

// Info returns the live process with this PID.
func Info(pid int) (Proc, error) {
	if pid <= 0 {
		return Proc{}, ErrNotFound
	}
	return info(pid)
}

// Alive reports whether root (same PID AND same start time) is still running.
func Alive(root Proc) bool {
	st, err := startOf(root.PID)
	return err == nil && st == root.Start
}

// DescendsFrom reports whether pid is root itself or a descendant of root.
func DescendsFrom(pid int, root Proc) (bool, error) {
	return descends(walkLookup(), pid, root)
}

// descends walks the parent chain from pid. A link is followed only while
// the parent started no later than the child; a parent that started later
// is a reused PID, so the chain is broken there (no false match after reuse).
func descends(lookup func(int) (Proc, error), pid int, root Proc) (bool, error) {
	if root.PID <= 0 || root.Start == 0 {
		return false, ErrNotFound
	}
	cur, err := lookup(pid)
	if err != nil {
		return false, err
	}
	for i := 0; i < MaxDepth; i++ {
		if cur.PID == root.PID {
			return cur.Start == root.Start, nil
		}
		if cur.PPID <= 0 || cur.PPID == cur.PID {
			return false, nil
		}
		parent, err := lookup(cur.PPID)
		if err != nil {
			return false, nil // parent gone: chain broken
		}
		// A parent that started after its child is a reused PID: the chain
		// is broken there (fail closed). Where start times are fine-grained
		// (Windows, 100ns) a tie is treated the same way; on Linux (10ms
		// ticks) a parent and the child it just forked often tie.
		if parent.Start == 0 || parent.Start > cur.Start || (tieIsReuse && parent.Start == cur.Start) {
			return false, nil // PID reused by a newer process
		}
		cur = parent
	}
	return false, nil
}
