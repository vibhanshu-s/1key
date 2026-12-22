//go:build linux

package onekey

import (
	"os"
	"path/filepath"
)

// xdgDir returns 1Key's folder below the XDG base directory named by env, or
// below fallback in the home folder. A relative path in env is ignored, as the
// XDG specification asks.
func xdgDir(env, fallback string) (string, error) {
	if d := os.Getenv(env); filepath.IsAbs(d) {
		return filepath.Join(d, "1key"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, fallback, "1key"), nil
}

// userDataDir holds everything secret: the datastore, the key items and
// run.json. People publish or sync ~/.config as "dotfiles", so it is not there,
// unless an earlier build already keeps a 1Key there.
func userDataDir() (string, error) {
	data, err := xdgDir("XDG_DATA_HOME", ".local/share")
	if err != nil {
		return "", err
	}
	if old, err := xdgDir("XDG_CONFIG_HOME", ".config"); err == nil && !exists(filepath.Join(data, DBFileName)) && exists(filepath.Join(old, DBFileName)) {
		return old, nil
	}
	return data, nil
}

// configDir is where onekey.json of the 1Key in dir is: the XDG config folder
// for the user's own 1Key, and dir itself for one chosen with ONEKEY_HOME.
func configDir(dir string) string {
	data, err := xdgDir("XDG_DATA_HOME", ".local/share")
	if err != nil || filepath.Clean(dir) != data {
		return dir
	}
	conf, err := xdgDir("XDG_CONFIG_HOME", ".config")
	if err != nil {
		return dir
	}
	return conf
}
