package main

// Starting, installing and updating 1Key for Linux, which is one file in a
// terminal: a new one takes the place of this process.

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"1api.local/core/internal/onekey"
)

// launchApp goes on as exe, in this terminal. It only returns if that failed.
func launchApp(exe string) error { return syscall.Exec(exe, []string{exe}, os.Environ()) }

func runHidden(ctx context.Context, exe string, args ...string) error {
	return exec.CommandContext(ctx, exe, args...).Run()
}

func endOneKey(int) error { return errors.New("not on this system") }

func askUser(string) bool { return false }

func windowsSession() string { return "" }

// ours reports whether this user may replace the program at path: one that came
// with the system or a package manager is theirs to update.
func ours(path string) bool {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid() && unix.Access(filepath.Dir(path), unix.W_OK) == nil
}

// updateTo is the program that an update replaces: this one.
func updateTo() (dir, name string, ok bool) {
	exe, err := os.Executable()
	if err != nil || !ours(exe) {
		return "", "", false
	}
	return filepath.Dir(exe), filepath.Base(exe), true
}

// binDir is where programs of one user belong (XDG, "$HOME/.local/bin").
func binDir() (string, error) {
	home, err := userHome()
	return filepath.Join(home, ".local", "bin"), err
}

// installTo is where the command 1key would be put. ok is false if it is there
// already: this program runs from there, or from a folder in the PATH.
func installTo() (string, bool) {
	exe, err := os.Executable()
	if err != nil {
		return "", false
	}
	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		if filepath.IsAbs(d) && sameFile(filepath.Join(d, "1key"), exe) {
			return "", false
		}
	}
	dir, err := binDir()
	to := filepath.Join(dir, "1key")
	return to, err == nil && !strings.HasPrefix(exe, "/usr/") && !sameFile(to, exe)
}

func installCopy() (string, error) {
	dir, err := binDir()
	if err != nil {
		return "", err
	}
	return onekey.KeepCopy(dir, selfPath())
}
