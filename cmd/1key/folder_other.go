//go:build !windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

func documentsBackupDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Documents", "1Key Backups"), nil
}

func showFolder(dir string) error {
	open := "xdg-open"
	if runtime.GOOS == "darwin" {
		open = "/usr/bin/open"
	}
	c := exec.Command(open, dir)
	if err := c.Start(); err != nil {
		return err
	}
	go func() { _ = c.Wait() }()
	return nil
}
