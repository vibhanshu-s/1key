//go:build !windows

package main

import (
	"os"
	"runtime"
	"strconv"
	"testing"
)

func assertMemoryProtected(t *testing.T, pid int) {
	t.Helper()
	if runtime.GOOS != "linux" || os.Getuid() == 0 {
		return
	}
	if f, err := os.Open("/proc/" + strconv.Itoa(pid) + "/mem"); err == nil {
		f.Close()
		t.Error("another program can open 1Key's memory")
	}
}
