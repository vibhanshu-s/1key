//go:build darwin

package egress

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

// parseLsofF parses `lsof -nP -a -p <pid> -i -FpfnPT` field-mode output.
func parseLsofF(out string, pid int) []socketEntry {
	var entries []socketEntry
	var proto, name, state string
	flush := func() {
		if name == "" {
			return
		}
		local, remote := name, "0.0.0.0:0"
		if idx := strings.Index(name, "->"); idx >= 0 {
			local = name[:idx]
			remote = name[idx+2:]
		} else {
			state = "LISTENING"
		}
		p := strings.ToUpper(proto)
		if p != "TCP" && p != "UDP" {
			p = "TCP"
		}
		if p == "UDP" {
			state = "UDP"
		}
		entries = append(entries, socketEntry{Proto: p, Local: local, Remote: remote, State: state, PID: pid})
		name, state = "", ""
	}
	for _, line := range strings.Split(out, "\n") {
		if line == "" {
			continue
		}
		switch line[0] {
		case 'f':
			flush()
		case 'P':
			proto = line[1:]
		case 'n':
			name = line[1:]
		case 'T':
			if strings.HasPrefix(line, "TST=") {
				state = strings.TrimPrefix(line, "TST=")
			}
		}
	}
	flush()
	return entries
}

func listProcessSockets(pid int) ([]socketEntry, error) {
	out, err := exec.Command("lsof", "-nP", "-a", "-p", strconv.Itoa(pid), "-i", "-FpfnPT").Output()
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok && len(exitErr.Stderr) == 0 && len(out) == 0 {
			return nil, nil
		}
		return nil, fmt.Errorf("lsof: %w", err)
	}
	return parseLsofF(string(out), pid), nil
}
