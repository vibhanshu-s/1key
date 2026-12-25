package onekey

// A copy of 1Key in a folder of its own, for the agents. Their settings hold
// the path of the file they start. If that were the downloaded file, moving or
// deleting it would cut every agent off.

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
)

const (
	copyOld  = "1key-old-"
	copyNote = "update.json" // the signed note of an update, beside the copy
)

// KeepCopy makes the copy in dir the same as self, the program that is
// running, and returns its path. Whatever else is there, an earlier or later
// version or something that is not 1Key at all, is replaced: the user has just
// chosen to start self, and nothing says who made the other.
func KeepCopy(dir, self string) (string, error) {
	to := filepath.Join(dir, "1key"+exeEnding)
	old, _ := filepath.Glob(filepath.Join(dir, copyOld+"*"))
	for _, f := range old {
		_ = os.Remove(f) // one that an agent still runs goes next time
	}
	if a, err := os.Stat(self); err == nil {
		if b, err := os.Stat(to); err == nil && os.SameFile(a, b) {
			return to, nil
		}
	}
	body, err := os.ReadFile(self)
	if err != nil {
		return "", errors.New("could not read 1Key's own file")
	}
	if have, err := os.ReadFile(to); err == nil && bytes.Equal(have, body) {
		return to, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", errors.New("could not create " + dir)
	}
	if err := replaceProgram(to, body); err != nil {
		return "", err
	}
	return to, nil
}

// replaceProgram also replaces a program that is running: Windows does not let
// it be overwritten, but it may be renamed.
func replaceProgram(to string, body []byte) error {
	err := writeFileAtomic(to, body, 0o700)
	if err == nil || !exists(to) {
		return err
	}
	aside := filepath.Join(filepath.Dir(to), copyOld+RandomToken()[:12]+filepath.Ext(to))
	if os.Rename(to, aside) != nil {
		return err
	}
	if err := writeFileAtomic(to, body, 0o700); err != nil {
		return errors.Join(err, os.Rename(aside, to))
	}
	return nil
}
