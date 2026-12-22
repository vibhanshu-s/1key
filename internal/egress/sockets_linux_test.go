//go:build linux

package egress

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// decodeProcNetAddr decodes /proc/net/{tcp,udp}{,6} "HEXADDR:HEXPORT" values.
// IPv4 is one little-endian 32-bit word; IPv6 is four little-endian 32-bit
// words.
func decodeProcNetAddr(s string) (host, port string, ok bool) {
	parts := strings.SplitN(s, ":", 2)
	if len(parts) != 2 {
		return "", "", false
	}
	portNum, err := strconv.ParseUint(parts[1], 16, 16)
	if err != nil {
		return "", "", false
	}
	raw, err := hex.DecodeString(parts[0])
	if err != nil {
		return "", "", false
	}
	switch len(raw) {
	case 4:
		addr := netip.AddrFrom4([4]byte{raw[3], raw[2], raw[1], raw[0]})
		return addr.String(), strconv.FormatUint(portNum, 10), true
	case 16:
		var out [16]byte
		for i := 0; i < 4; i++ {
			for j := 0; j < 4; j++ {
				out[i*4+j] = raw[i*4+(3-j)]
			}
		}
		addr := netip.AddrFrom16(out)
		return addr.String(), strconv.FormatUint(portNum, 10), true
	default:
		return "", "", false
	}
}

var procNetStates = map[string]string{
	"01": "ESTABLISHED",
	"02": "SYN_SENT",
	"03": "SYN_RECV",
	"04": "FIN_WAIT1",
	"05": "FIN_WAIT2",
	"06": "TIME_WAIT",
	"07": "CLOSE",
	"08": "CLOSE_WAIT",
	"09": "LAST_ACK",
	"0A": "LISTENING",
	"0B": "CLOSING",
}

// parseProcNetTable parses one /proc/<pid>/net/{tcp,udp}{,6} table and keeps
// rows whose socket inode belongs to pid.
func parseProcNetTable(proto, table string, pid int, inodes map[string]bool) []socketEntry {
	var entries []socketEntry
	lines := strings.Split(table, "\n")
	for i, line := range lines {
		if i == 0 || strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		inode := fields[9]
		if !inodes[inode] {
			continue
		}
		localHost, localPort, okLocal := decodeProcNetAddr(fields[1])
		remoteHost, remotePort, okRemote := decodeProcNetAddr(fields[2])
		if !okLocal || !okRemote {
			continue
		}
		state := procNetStates[strings.ToUpper(fields[3])]
		if state == "" {
			state = strings.ToUpper(fields[3])
		}
		entries = append(entries, socketEntry{
			Proto:  proto,
			Local:  net.JoinHostPort(localHost, localPort),
			Remote: net.JoinHostPort(remoteHost, remotePort),
			State:  state,
			PID:    pid,
		})
	}
	return entries
}

func listProcessSockets(pid int) ([]socketEntry, error) {
	fdDir := fmt.Sprintf("/proc/%d/fd", pid)
	fdEntries, err := os.ReadDir(fdDir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", fdDir, err)
	}
	inodes := make(map[string]bool)
	for _, e := range fdEntries {
		link, err := os.Readlink(filepath.Join(fdDir, e.Name()))
		if err != nil {
			continue
		}
		if strings.HasPrefix(link, "socket:[") && strings.HasSuffix(link, "]") {
			inodes[strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")] = true
		}
	}
	if len(inodes) == 0 {
		return nil, nil
	}
	tables := []struct {
		proto string
		path  string
	}{
		{"TCP", fmt.Sprintf("/proc/%d/net/tcp", pid)},
		{"TCP", fmt.Sprintf("/proc/%d/net/tcp6", pid)},
		{"UDP", fmt.Sprintf("/proc/%d/net/udp", pid)},
		{"UDP", fmt.Sprintf("/proc/%d/net/udp6", pid)},
	}
	var entries []socketEntry
	readAny := false
	for _, t := range tables {
		data, err := os.ReadFile(t.path)
		if err != nil {
			continue
		}
		readAny = true
		entries = append(entries, parseProcNetTable(t.proto, string(data), pid, inodes)...)
	}
	if !readAny {
		return nil, fmt.Errorf("no /proc/%d/net tables readable", pid)
	}
	return entries, nil
}
