//go:build windows

package procpeer

import (
	"encoding/binary"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Supported reports whether this OS can bind keys to processes.
const Supported = true

const tieIsReuse = true

var (
	iphlpapi            = windows.NewLazySystemDLL("iphlpapi.dll")
	getExtendedTcpTable = iphlpapi.NewProc("GetExtendedTcpTable")
)

const (
	afInet                 = 2
	afInet6                = 23
	tcpTableOwnerPidAll    = 5
	errInsufficientBuffer  = 122
	processQueryLimitedInf = 0x1000
	synchronize            = 0x00100000
	waitTimeout            = 0x00000102
)

func ownerOf(caddr netip.Addr, cport uint16, saddr netip.Addr, sport uint16) (int, error) {
	// Search both tables: a dual-stack client socket reaching 127.0.0.1 is
	// listed in the IPv6 table as ::ffff:127.0.0.1 (compared unmapped).
	if caddr.Is4() {
		if pid, err := ownerIn(false, caddr, cport, saddr, sport); err == nil {
			return pid, nil
		}
	}
	return ownerIn(true, caddr, cport, saddr, sport)
}

func ownerIn(v6 bool, caddr netip.Addr, cport uint16, saddr netip.Addr, sport uint16) (int, error) {
	af, rowLen, addrLen := uint32(afInet), 24, 4
	if v6 {
		af, rowLen, addrLen = afInet6, 56, 16
	}
	var size uint32
	var buf []byte
	for attempt := 0; attempt < 5; attempt++ {
		var p uintptr
		if len(buf) > 0 {
			p = uintptr(unsafe.Pointer(&buf[0]))
		}
		r, _, _ := getExtendedTcpTable.Call(p, uintptr(unsafe.Pointer(&size)), 0, uintptr(af), tcpTableOwnerPidAll, 0)
		if r == 0 && len(buf) > 0 {
			break
		}
		if r != errInsufficientBuffer && !(r == 0 && len(buf) == 0) {
			return 0, ErrNotFound
		}
		buf = make([]byte, size+4096)
		size = uint32(len(buf))
	}
	if len(buf) < 4 {
		return 0, ErrNotFound
	}
	n := int(binary.LittleEndian.Uint32(buf[:4]))
	for i := 0; i < n; i++ {
		off := 4 + i*rowLen
		if off+rowLen > len(buf) {
			break
		}
		row := buf[off : off+rowLen]
		var la, ra netip.Addr
		var lp, rp uint16
		var pid uint32
		if addrLen == 4 {
			// MIB_TCPROW_OWNER_PID: state, localAddr, localPort, remoteAddr, remotePort, pid
			la = netip.AddrFrom4([4]byte(row[4:8]))
			lp = binary.BigEndian.Uint16(row[8:10])
			ra = netip.AddrFrom4([4]byte(row[12:16]))
			rp = binary.BigEndian.Uint16(row[16:18])
			pid = binary.LittleEndian.Uint32(row[20:24])
		} else {
			// MIB_TCP6ROW_OWNER_PID: localAddr[16], localScope, localPort, remoteAddr[16], remoteScope, remotePort, state, pid
			la = netip.AddrFrom16([16]byte(row[0:16])).Unmap()
			lp = binary.BigEndian.Uint16(row[20:22])
			ra = netip.AddrFrom16([16]byte(row[24:40])).Unmap()
			rp = binary.BigEndian.Uint16(row[44:46])
			pid = binary.LittleEndian.Uint32(row[52:56])
		}
		if la == caddr && lp == cport && ra == saddr && rp == sport && pid != 0 {
			return int(pid), nil
		}
	}
	return 0, ErrNotFound
}

func info(pid int) (Proc, error) {
	h, err := syscall.OpenProcess(processQueryLimitedInf|synchronize, false, uint32(pid))
	if err != nil {
		return Proc{}, ErrNotFound
	}
	defer syscall.CloseHandle(h)
	// Running means "not signalled" (an exit code of 259 is not proof).
	if ev, _ := syscall.WaitForSingleObject(h, 0); ev != waitTimeout {
		return Proc{}, ErrNotFound
	}
	var c, e, k, u syscall.Filetime
	if syscall.GetProcessTimes(h, &c, &e, &k, &u) != nil {
		return Proc{}, ErrNotFound
	}
	start := uint64(c.HighDateTime)<<32 | uint64(c.LowDateTime)
	ppid, err := parentOf(uint32(pid))
	if err != nil {
		return Proc{}, err
	}
	return Proc{PID: pid, PPID: ppid, Start: start}, nil
}

// walkLookup takes ONE process snapshot for a whole ancestor walk.
func walkLookup() func(int) (Proc, error) {
	parents, err := snapshotParents()
	return func(pid int) (Proc, error) {
		if err != nil {
			return Proc{}, ErrNotFound
		}
		ppid, ok := parents[uint32(pid)]
		if !ok {
			return Proc{}, ErrNotFound
		}
		start, err := startOf(pid)
		if err != nil {
			return Proc{}, err
		}
		return Proc{PID: pid, PPID: ppid, Start: start}, nil
	}
}

func startOf(pid int) (uint64, error) {
	h, err := syscall.OpenProcess(processQueryLimitedInf|synchronize, false, uint32(pid))
	if err != nil {
		return 0, ErrNotFound
	}
	defer syscall.CloseHandle(h)
	if ev, _ := syscall.WaitForSingleObject(h, 0); ev != waitTimeout {
		return 0, ErrNotFound
	}
	var c, e, k, u syscall.Filetime
	if syscall.GetProcessTimes(h, &c, &e, &k, &u) != nil {
		return 0, ErrNotFound
	}
	return uint64(c.HighDateTime)<<32 | uint64(c.LowDateTime), nil
}

func snapshotParents() (map[uint32]int, error) {
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, ErrNotFound
	}
	defer syscall.CloseHandle(snap)
	out := map[uint32]int{}
	var pe syscall.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	for err = syscall.Process32First(snap, &pe); err == nil; err = syscall.Process32Next(snap, &pe) {
		out[pe.ProcessID] = int(pe.ParentProcessID)
	}
	return out, nil
}

func parentOf(pid uint32) (int, error) {
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return 0, ErrNotFound
	}
	defer syscall.CloseHandle(snap)
	var pe syscall.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	for err = syscall.Process32First(snap, &pe); err == nil; err = syscall.Process32Next(snap, &pe) {
		if pe.ProcessID == pid {
			return int(pe.ParentProcessID), nil
		}
	}
	return 0, ErrNotFound
}
