//go:build windows

package egress

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

// parseNetstatWindows parses `netstat -ano` output and returns TCP/UDP rows
// owned by pid. Rows are matched by PID (last column), independent of
// localized state names: listeners are identified by a zero remote port and a
// loopback local address.
func parseNetstatWindows(out string, pid int) []socketEntry {
	var entries []socketEntry
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		proto := strings.ToUpper(fields[0])
		if proto != "TCP" && proto != "UDP" {
			continue
		}
		rowPID, err := strconv.Atoi(fields[len(fields)-1])
		if err != nil || rowPID != pid {
			continue
		}
		switch proto {
		case "TCP":
			if len(fields) < 5 {
				continue
			}
			entries = append(entries, socketEntry{
				Proto:  proto,
				Local:  fields[1],
				Remote: fields[2],
				State:  fields[3],
				PID:    pid,
			})
		case "UDP":
			entries = append(entries, socketEntry{
				Proto:  proto,
				Local:  fields[1],
				Remote: fields[2],
				State:  "UDP",
				PID:    pid,
			})
		}
	}
	return entries
}

func listProcessSockets(pid int) ([]socketEntry, error) {
	out, err := exec.Command("netstat", "-ano").Output()
	if err != nil {
		return nil, fmt.Errorf("netstat -ano: %w", err)
	}
	return parseNetstatWindows(string(out), pid), nil
}

var (
	kernel32DLL                  = syscall.NewLazyDLL("kernel32.dll")
	procGenerateConsoleCtrlEvent = kernel32DLL.NewProc("GenerateConsoleCtrlEvent")
)
