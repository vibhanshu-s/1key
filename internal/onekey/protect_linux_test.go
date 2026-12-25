//go:build linux

package onekey

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"

	"1api.local/core/internal/gateway"
	"1api.local/core/internal/procpeer"
)

// TestPeerHelper is a program that protects itself and then calls 1Key.
func TestPeerHelper(t *testing.T) {
	addr := os.Getenv("ONEKEY_PEER_ADDR")
	if addr == "" {
		t.Skip("helper only")
	}
	if ProtectMCP() != nil {
		os.Exit(3)
	}
	c, err := net.Dial(os.Getenv("ONEKEY_PEER_NET"), addr)
	if err != nil {
		os.Exit(4)
	}
	_, _ = c.Write([]byte("hi\n"))
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	os.Exit(0)
}

// `1key mcp` is closed to other programs of the user, and 1Key still knows
// which program is calling: over its private socket the kernel says so. Over
// TCP it could not, because Linux hides /proc/<pid>/fd of such a process.
func TestMCPCallerCanBeIdentified(t *testing.T) {
	owner := func(ln net.Listener) (int, *exec.Cmd, func(), error) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestPeerHelper$")
		cmd.Env = append(os.Environ(), "ONEKEY_PEER_ADDR="+ln.Addr().String(), "ONEKEY_PEER_NET="+ln.Addr().Network())
		in, _ := cmd.StdinPipe()
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		c, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		_, _ = bufio.NewReader(c).ReadString('\n')
		peer := gateway.Peer{Remote: c.RemoteAddr().String(), Local: c.LocalAddr().String()}
		p, err := osBinder{}.Owner(peer)
		if err == nil {
			if err := (osBinder{}).Allowed(peer, p); err != nil {
				t.Errorf("the caller may not go on: %v", err)
			}
			if err := (osBinder{}).Allowed(peer, procpeer.Proc{PID: p.PID, Start: p.Start + 1}); err == nil {
				t.Error("another process with the same number was taken for the caller")
			}
		}
		end := func() {
			in.Close()
			_ = cmd.Wait()
			if _, err := (osBinder{}).Owner(peer); err == nil {
				t.Error("a caller that has ended is still recognised")
			}
			c.Close()
		}
		return p.PID, cmd, end, err
	}

	t.Setenv("XDG_RUNTIME_DIR", "")
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ln, path, err := ListenPrivate(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got, cmd, end, err := owner(ln)
	if err != nil || got != cmd.Process.Pid {
		t.Fatalf("`1key mcp` was not recognised: pid %d, want %d, %v", got, cmd.Process.Pid, err)
	}
	if os.Getuid() != 0 { // root sees everything
		if _, err := os.ReadDir("/proc/" + strconv.Itoa(got) + "/fd"); err == nil {
			t.Error("other programs can look into `1key mcp`")
		}
		if f, err := os.Open("/proc/" + strconv.Itoa(got) + "/mem"); err == nil {
			f.Close()
			t.Error("other programs can open the memory of `1key mcp`")
		}
	}
	end()
	if fi, err := os.Lstat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the socket is open to others: %v %v", fi, err)
	}
	if _, _, err := ListenPrivate(dir); err == nil {
		// A second 1Key gets a folder of its own, never the first one's place.
		if c, err := net.Dial("unix", path); err != nil {
			t.Fatal("the first socket is gone")
		} else {
			c.Close()
		}
	}

	if os.Getuid() != 0 {
		tcp, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer tcp.Close()
		_, _, end, err := owner(tcp)
		if err == nil {
			t.Error("over TCP a closed caller was recognised: is it really closed?")
		}
		end()
	}
}

// The socket is used only in a folder that is the user's alone.
func TestPrivateSocketFolder(t *testing.T) {
	open := t.TempDir()
	if err := os.Chmod(open, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_RUNTIME_DIR", open)
	ln, path, err := ListenPrivate(open)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if filepath.Dir(path) == open {
		t.Fatal("the socket is in a folder that others can open")
	}
	go func() {
		_ = http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("{}")) }))
	}()
	cl, err := NewClient(RunInfo{ControlAddr: "127.0.0.1:1", ControlToken: "x", ControlSocket: path})
	if err != nil {
		t.Fatal(err)
	}
	if err := cl.send(context.Background(), "GET", "status", nil, nil); err != nil {
		t.Fatalf("the client does not use the socket: %v", err)
	}
	if err := os.Chmod(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	cl.hc.CloseIdleConnections()
	if err := cl.send(context.Background(), "GET", "status", nil, nil); err == nil {
		t.Fatal("the client used a socket that others could have put there")
	}
}
