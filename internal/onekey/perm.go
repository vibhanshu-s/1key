package onekey

// Protected permissions for 1Key's own data folder.
//
// On Windows, os.Chmod does not change NTFS ACLs, so inherited ACEs from the
// parent folder (for example a local group with read access to %TEMP%) could
// let other local accounts read run.json (the control token) and the key
// items. On every platform 1Key therefore restricts only its own data folder:
// the current user and SYSTEM, a protected DACL with no inherited ACEs, and
// the same ACL on every file and subfolder inside it.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// dataDirPermissionError wraps a failure to apply the protected permissions.
func dataDirPermissionError(dir string, err error) error {
	return fmt.Errorf("could not restrict permissions on the 1Key data folder %s to your account and SYSTEM: %v. 1Key will not read or store keys until this succeeds", dir, err)
}

// checkOwnDataDir refuses to touch a folder that is not 1Key's own data
// folder: it must not exist yet, be empty, or already hold a 1Key datastore
// (or only 1Key data files).
func checkOwnDataDir(dir string) error {
	st, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("could not inspect %s: %v", dir, err)
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return errors.New("the 1Key data folder " + dir + " is a symbolic link; point ONEKEY_HOME at a real folder")
	}
	if !st.IsDir() {
		return errors.New("the 1Key data folder " + dir + " is not a directory")
	}
	if _, err := os.Stat(filepath.Join(dir, DBFileName)); err == nil {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("could not inspect %s: %v", dir, err)
	}
	if len(entries) == 0 {
		return nil
	}
	for _, e := range entries {
		if !isOneKeyDataName(e.Name()) {
			return errors.New("refusing to change permissions on " + dir + ": it is not a 1Key data folder (it holds other files). Use an empty folder or unset ONEKEY_HOME")
		}
	}
	return nil
}

const (
	asidePrefix = "set-aside-"
	tempPrefix  = ".1key-"
)

func isOneKeyDataName(name string) bool {
	switch name {
	case DBFileName, DBFileName + ".lock", DBFileName + "-integrity.v1.json", "onekey.json", "run.json", "keys", channelFile, passChangeFile, recoveryFile:
		return true
	}
	return strings.HasPrefix(name, DBFileName+"-") || // -wal, -shm, -journal
		strings.HasPrefix(name, asidePrefix) || // SetAside
		strings.HasPrefix(name, tempPrefix) && strings.HasSuffix(name, ".tmp") // left by a crash
}

// hardenDataTree applies the protected permissions to dir and everything in
// it. Symlinks are never followed.
func hardenDataTree(dir string) error {
	if err := checkOwnDataDir(dir); err != nil {
		return err
	}
	if err := hardenDataPath(dir, true); err != nil {
		return err
	}
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if p == dir || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			if err := hardenDataPath(p, true); err != nil {
				return fmt.Errorf("%s: %w", p, err)
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		if err := hardenDataPath(p, false); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		return nil
	})
}

// writeDataFileAtomic is writeFileAtomic for files inside 1Key's own data
// folder. The temporary file gets the protected ACL before any bytes (for
// example the run.json control token) are written, and the directory is
// hardened first so the file inherits the same protection from the start.
func writeDataFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := checkOwnDataDir(dir); err != nil {
		return err
	}
	if err := hardenDataPath(dir, true); err != nil {
		return dataDirPermissionError(dir, err)
	}
	return writeSecureFile(path, data, perm)
}

// writeSecureFile replaces path, whose folder is already protected. The new
// file is complete and on disk before it takes path's place.
func writeSecureFile(path string, data []byte, perm os.FileMode) error {
	return writeSecureFrom(path, bytes.NewReader(data), perm)
}

// replaceFile renames from to to. Virus scanners and sync tools hold files
// open for a moment, so on Windows it tries for a while.
func replaceFile(from, to string) error {
	return patiently(func() error { return os.Rename(from, to) })
}

func patiently(f func() error) error {
	err := f()
	for i := 0; i < 15 && err != nil && !errors.Is(err, os.ErrNotExist) && runtime.GOOS == "windows"; i++ {
		time.Sleep(100 * time.Millisecond)
		err = f()
	}
	return err
}

func writeSecureFrom(path string, data io.Reader, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := createSecureTemp(dir, tempPrefix+"*.tmp", perm)
	if err != nil {
		return dataDirPermissionError(dir, err)
	}
	name := tmp.Name()
	_, werr := io.Copy(tmp, data)
	if werr == nil {
		werr = tmp.Sync()
	}
	cerr := tmp.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(name)
		return errors.New("could not write " + path)
	}
	// Before it takes its place: after that, nothing may fail any more.
	if err := hardenDataPath(name, false); err != nil {
		_ = os.Remove(name)
		return dataDirPermissionError(dir, err)
	}
	if err := replaceFile(name, path); err != nil {
		_ = os.Remove(name)
		return errors.New("could not replace " + path + " (is it open in another program?)")
	}
	return nil
}
