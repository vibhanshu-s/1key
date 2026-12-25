//go:build linux

package onekey

// The command line and `1key mcp` reach the running 1Key through a socket in a
// folder that only this user can open. The kernel itself says which process is
// at the other end (SO_PEERCRED), so 1Key does not have to look into that
// process, and `1key mcp` can be closed to other programs like 1Key itself.
// Over TCP, 1Key would find the caller in /proc/<pid>/fd, which Linux hides
// once a process is closed.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"

	"1api.local/core/internal/procpeer"
)

// maxSocketPath is what fits into a socket's address, with its final zero.
const maxSocketPath = 107

var errPrivate = errors.New("1Key could not open its private connection for your agents. Set XDG_RUNTIME_DIR to a folder that only you can open")

// ListenPrivate opens the socket. Its path goes into run.json.
func ListenPrivate(dir string) (net.Listener, string, error) {
	h := sha256.Sum256([]byte(dir)) // each data folder has its own
	name := "1key-" + hex.EncodeToString(h[:8]) + ".sock"
	var in []string
	if d := os.Getenv("XDG_RUNTIME_DIR"); filepath.IsAbs(d) {
		in = append(in, d)
	}
	in = append(in, dir)
	for _, d := range in {
		if to := filepath.Join(d, name); len(to) <= maxSocketPath && onlyOurs(d) {
			if ln, err := listenPrivate(to); err == nil {
				return ln, to, nil
			}
		}
	}
	d, err := os.MkdirTemp("", "1key-") // made for this user alone
	if err != nil {
		return nil, "", errPrivate
	}
	to := filepath.Join(d, name)
	ln, err := listenPrivate(to)
	if err != nil || len(to) > maxSocketPath {
		_ = os.Remove(d)
		return nil, "", errPrivate
	}
	return &tempListener{ln, d}, to, nil
}

type tempListener struct {
	net.Listener
	dir string
}

func (l *tempListener) Close() error {
	err := l.Listener.Close()
	_ = os.Remove(l.dir)
	return err
}

// onlyOurs reports whether dir belongs to this user and nobody else may use it.
func onlyOurs(dir string) bool {
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || fi.Mode().Perm()&0o077 != 0 {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}

func listenPrivate(path string) (net.Listener, error) {
	if c, err := dialSocket(context.Background(), path); err == nil {
		c.Close()
		return nil, errPrivate // another 1Key is there
	} else if errors.Is(err, syscall.ECONNREFUSED) {
		_ = os.Remove(path) // left by a crash
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return &privateListener{ln}, nil
}

type privateListener struct{ *net.UnixListener }

// Accept refuses other users, and every caller the kernel does not name.
func (l *privateListener) Accept() (net.Conn, error) {
	for {
		c, err := l.UnixListener.AcceptUnix()
		if err != nil {
			return nil, err
		}
		if who, err := callerOf(c); err == nil {
			return &privateConn{c, processAddr(who)}, nil
		}
		c.Close()
	}
}

func callerOf(c *net.UnixConn) (procpeer.Proc, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return procpeer.Proc{}, err
	}
	var cred *unix.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) { cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil {
		return procpeer.Proc{}, err
	}
	if cerr != nil {
		return procpeer.Proc{}, cerr
	}
	if int(cred.Uid) != os.Getuid() {
		return procpeer.Proc{}, errors.New("another user")
	}
	// With its start time, so that a later process with the same number is
	// not taken for it.
	return procpeer.Info(int(cred.Pid))
}

// privateConn has the caller as its remote address, where peerOf finds it.
type privateConn struct {
	net.Conn
	who processAddr
}

func (c *privateConn) RemoteAddr() net.Addr { return c.who }

func dialPrivate(ctx context.Context, path string) (net.Conn, error) {
	if !filepath.IsAbs(path) || !onlyOurs(filepath.Dir(path)) {
		return nil, errPrivate
	}
	return dialSocket(ctx, path)
}
