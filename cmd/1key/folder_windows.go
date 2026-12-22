package main

import (
	"os/exec"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func documentsBackupDir() (string, error) {
	docs, err := windows.KnownFolderPath(windows.FOLDERID_Documents, 0)
	if err != nil {
		return "", err
	}
	return filepath.Join(docs, "1Key Backups"), nil
}

func showFolder(dir string) error {
	win, err := windows.GetWindowsDirectory()
	if err != nil {
		return err
	}
	c := exec.Command(filepath.Join(win, "explorer.exe"), dir)
	if err := c.Start(); err != nil {
		return err
	}
	return c.Process.Release()
}
