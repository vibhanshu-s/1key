package store

import (
	"bufio"
	"io"
	"strconv"
	"strings"
)

// parseLinuxMountInfo returns the filesystem type for absPath from a Linux
// /proc/self/mountinfo stream. The longest matching mount point wins; when two
// mounts share the same mount point length, the last entry wins because it is
// the effective/overmounting entry in mountinfo order.
func parseLinuxMountInfo(r io.Reader, absPath string) (string, bool) {
	bestLen := -1
	bestType := ""
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := scanner.Text()
		sep := strings.Index(line, " - ")
		if sep < 0 {
			continue
		}
		left := strings.Fields(line[:sep])
		right := strings.Fields(line[sep+3:])
		if len(left) < 5 || len(right) < 1 {
			continue
		}
		mountPoint := unescapeMountInfo(left[4])
		if mountPoint == "" || !pathWithin(absPath, mountPoint) {
			continue
		}
		if len(mountPoint) >= bestLen {
			bestLen = len(mountPoint)
			bestType = right[0]
		}
	}
	if bestType == "" {
		return "", false
	}
	return bestType, true
}

func pathWithin(path, mountPoint string) bool {
	if path == mountPoint {
		return true
	}
	if mountPoint == "/" {
		return strings.HasPrefix(path, "/")
	}
	return strings.HasPrefix(path, mountPoint+"/")
}

func unescapeMountInfo(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
