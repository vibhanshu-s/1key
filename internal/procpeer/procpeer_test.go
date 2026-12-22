package procpeer

import (
	"bufio"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"testing"
)

func TestDescendsChain(t *testing.T) {
	tbl := map[int]Proc{
		1:  {PID: 1, PPID: 0, Start: 1},
		10: {PID: 10, PPID: 1, Start: 100},  // root
		11: {PID: 11, PPID: 10, Start: 110}, // child
		12: {PID: 12, PPID: 11, Start: 120}, // grandchild
		20: {PID: 20, PPID: 1, Start: 50},   // unrelated
		30: {PID: 30, PPID: 10, Start: 90},  // claims root as parent but started BEFORE it: reused PID
		40: {PID: 40, PPID: 99, Start: 130}, // parent gone
		60: {PID: 60, PPID: 10, Start: 100}, // same start tick as root
	}
	look := func(pid int) (Proc, error) {
		p, ok := tbl[pid]
		if !ok {
			return Proc{}, ErrNotFound
		}
		return p, nil
	}
	root := tbl[10]
	cases := map[int]bool{10: true, 11: true, 12: true, 20: false, 30: false, 40: false, 1: false, 60: !tieIsReuse}
	for pid, want := range cases {
		got, _ := descends(look, pid, root)
		if got != want {
			t.Errorf("pid %d: got %v want %v", pid, got, want)
		}
	}
	// Same PID, different start (root restarted/reused) must not match.
	if ok, _ := descends(look, 11, Proc{PID: 10, Start: 101}); ok {
		t.Fatal("matched root with wrong start time")
	}
	if ok, _ := descends(look, 11, Proc{}); ok {
		t.Fatal("matched zero root")
	}
	// Cycle protection.
	tbl[50] = Proc{PID: 50, PPID: 51, Start: 5}
	tbl[51] = Proc{PID: 51, PPID: 50, Start: 5}
	if ok, _ := descends(look, 50, root); ok {
		t.Fatal("cycle matched")
	}
}

func TestOwnerRefusesNonLoopback(t *testing.T) {
	_, err := OwnerOf(netip.MustParseAddrPort("10.0.0.1:5"), netip.MustParseAddrPort("127.0.0.1:6"))
	if err == nil {
		t.Fatal("expected refusal")
	}
}

// TestHelperProcess is run as a child: it connects to the given address and
// waits for the parent to close stdin.
func TestHelperProcess(t *testing.T) {
	addr := os.Getenv("PROCPEER_HELPER_ADDR")
	if addr == "" {
		t.Skip("helper only")
	}
	c, err := net.Dial("tcp", addr)
	if err != nil {
		os.Exit(3)
	}
	_, _ = c.Write([]byte("hi\n"))
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	os.Exit(0)
}

func TestRealOwnerAndDescent(t *testing.T) {
	if !Supported {
		_, err := Info(os.Getpid())
		if !errors.Is(err, ErrUnsupported) {
			t.Fatal("unsupported OS must fail closed")
		}
		t.Skip("process binding unsupported here (fails closed)")
	}
	self, err := Info(os.Getpid())
	if err != nil || self.Start == 0 {
		t.Fatalf("self info: %v %+v", err, self)
	}
	if !Alive(self) {
		t.Fatal("self not alive")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv := netip.MustParseAddrPort(ln.Addr().String())

	// 1. Connection from this process.
	go func() { c, _ := net.Dial("tcp", ln.Addr().String()); <-make(chan struct{}); _ = c }()
	c1, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	pid, err := OwnerOf(netip.MustParseAddrPort(c1.RemoteAddr().String()), srv)
	if err != nil || pid != os.Getpid() {
		t.Fatalf("own conn: pid=%d err=%v want %d", pid, err, os.Getpid())
	}

	// 2. Connection from a child process.
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$")
	cmd.Env = append(os.Environ(), "PROCPEER_HELPER_ADDR="+ln.Addr().String())
	stdin, _ := cmd.StdinPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { stdin.Close(); _ = cmd.Wait() }()
	c2, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	_, _ = bufio.NewReader(c2).ReadString('\n')
	cpid, err := OwnerOf(netip.MustParseAddrPort(c2.RemoteAddr().String()), srv)
	if err != nil || cpid != cmd.Process.Pid {
		t.Fatalf("child conn: pid=%d err=%v want %d", cpid, err, cmd.Process.Pid)
	}
	if ok, err := DescendsFrom(cpid, self); !ok || err != nil {
		t.Fatalf("child should descend from self: %v %v", ok, err)
	}
	child, err := Info(cpid)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := DescendsFrom(os.Getpid(), child); ok {
		t.Fatal("parent must not descend from child")
	}
	// A wrong start time for the right PID must not match.
	if ok, _ := DescendsFrom(cpid, Proc{PID: self.PID, Start: self.Start + 1}); ok {
		t.Fatal("matched stale root")
	}
	t.Log("child pid " + strconv.Itoa(cpid) + " verified")
}
