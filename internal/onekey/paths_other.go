//go:build !linux

package onekey

import (
	"os"
	"path/filepath"
)

func userDataDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "1key"), nil
}

// configDir is where onekey.json of the 1Key in dir is.
func configDir(dir string) string { return dir }
