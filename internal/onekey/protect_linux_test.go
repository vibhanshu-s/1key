//go:build linux

package onekey

import (
	"bufio"
	"net"
	"os"
	"os/exec"
	"testing"

	"1api.local/core/internal/gateway"
)

// TestPeerHelper is a program that protects itself and then calls 1Key.
func TestPeerHelper(t *testing.T) {
	addr := os.Getenv("ONEKEY_PEER_ADDR")
	if addr == "" {
		t.Skip("helper only")
	}
	protect := ProtectMCP
	if os.Getenv("ONEKEY_PEER_FULL") != "" {
		protect = ProtectProcess
	}
	if protect() != nil {
		os.Exit(3)
	}
	c, err := net.Dial("tcp", addr)
	if err != nil {
		os.Exit(4)
	}
	_, _ = c.Write([]byte("hi\n"))
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	os.Exit(0)
}

// 1Key ties an agent to its process through /proc/<pid>/fd. Linux hides that
// folder when the process is non-dumpable, so `1key mcp` must not be: every
// agent would be refused.
func TestMCPCallerCanBeIdentified(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	owner := func(full string) (int, int, error) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestPeerHelper$")
		cmd.Env = append(os.Environ(), "ONEKEY_PEER_ADDR="+ln.Addr().String(), "ONEKEY_PEER_FULL="+full)
		in, _ := cmd.StdinPipe()
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { in.Close(); _ = cmd.Wait() }()
		c, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, _ = bufio.NewReader(c).ReadString('\n')
		p, err := osBinder{}.Owner(gateway.Peer{Remote: c.RemoteAddr().String(), Local: c.LocalAddr().String()})
		return p.PID, cmd.Process.Pid, err
	}
	if got, want, err := owner(""); err != nil || got != want {
		t.Fatalf("`1key mcp` was not recognised: pid %d, want %d, %v", got, want, err)
	}
	if os.Getuid() == 0 {
		return // root sees everything
	}
	if _, _, err := owner("1"); err == nil {
		t.Error("a non-dumpable caller was recognised: ProtectMCP could protect `1key mcp` after all")
	}
}
