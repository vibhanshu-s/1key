//go:build !windows

package procpeer

import (
	"os"
	"strconv"
)

// Image returns the program file of a process, or "". For display only.
func Image(pid int) string {
	p, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
	if err != nil {
		return ""
	}
	return p
}
