//go:build linux

package procpeer

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Supported reports whether this OS can bind keys to processes.
const Supported = true

const tieIsReuse = false

func startOf(pid int) (uint64, error) {
	p, err := info(pid)
	return p.Start, err
}

func ownerOf(caddr netip.Addr, cport uint16, saddr netip.Addr, sport uint16) (int, error) {
	// Search both tables: a dual-stack client socket reaching 127.0.0.1 is
	// listed in tcp6 as ::ffff:127.0.0.1.
	inode, err := socketInode("/proc/net/tcp", caddr, cport, saddr, sport)
	if err != nil {
		inode, err = socketInode("/proc/net/tcp6", caddr, cport, saddr, sport)
	}
	if err != nil {
		return 0, err
	}
	want := "socket:[" + inode + "]"
	procs, _ := filepath.Glob("/proc/[0-9]*/fd/*")
	owner := 0
	for _, fd := range procs {
		if l, err := os.Readlink(fd); err == nil && l == want {
			pid, err := strconv.Atoi(strings.Split(fd, "/")[2])
			if err != nil {
				continue
			}
			// Several processes can hold one socket (inherited fd): refuse
			// unless it is a single process.
			if owner != 0 && owner != pid {
				return 0, ErrNotFound
			}
			owner = pid
		}
	}
	if owner == 0 {
		return 0, ErrNotFound
	}
	return owner, nil
}

func walkLookup() func(int) (Proc, error) { return info }

func parseHexAddr(s string) (netip.Addr, uint16, bool) {
	a, p, ok := strings.Cut(s, ":")
	if !ok {
		return netip.Addr{}, 0, false
	}
	raw, err := hex.DecodeString(a)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.Addr{}, 0, false
	}
	// The kernel prints each 32-bit word in host byte order.
	out := make([]byte, len(raw))
	for i := 0; i < len(raw); i += 4 {
		w := binary.BigEndian.Uint32(raw[i : i+4])
		binary.NativeEndian.PutUint32(out[i:i+4], w)
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	addr, _ := netip.AddrFromSlice(out)
	return addr.Unmap(), uint16(port), true
}

func socketInode(file string, caddr netip.Addr, cport uint16, saddr netip.Addr, sport uint16) (string, error) {
	f, err := os.Open(file)
	if err != nil {
		return "", ErrNotFound
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan() // header
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 10 {
			continue
		}
		la, lp, ok1 := parseHexAddr(fs[1])
		ra, rp, ok2 := parseHexAddr(fs[2])
		if ok1 && ok2 && la == caddr && lp == cport && ra == saddr && rp == sport && fs[9] != "0" {
			return fs[9], nil
		}
	}
	return "", ErrNotFound
}

func info(pid int) (Proc, error) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return Proc{}, ErrNotFound
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return Proc{}, ErrNotFound
	}
	fs := strings.Fields(s[i+1:])
	if len(fs) < 20 || fs[0] == "Z" || fs[0] == "X" {
		return Proc{}, ErrNotFound
	}
	ppid, err1 := strconv.Atoi(fs[1])
	start, err2 := strconv.ParseUint(fs[19], 10, 64)
	if err1 != nil || err2 != nil {
		return Proc{}, ErrNotFound
	}
	return Proc{PID: pid, PPID: ppid, Start: start + 1}, nil // +1: never 0
}
