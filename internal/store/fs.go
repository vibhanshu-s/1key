package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// isNetworkFSType reports whether a filesystem type name denotes a network or
// remote filesystem that must be refused. Local FUSE
// mounts such as ntfs-3g ("fuseblk") are not rejected by name alone.
func isNetworkFSType(fsType string) bool {
	t := strings.ToLower(strings.TrimSpace(fsType))
	if t == "" {
		return false
	}
	for _, prefix := range []string{
		"nfs", "cifs", "smb", "9p", "davfs", "sshfs", "fuse.sshfs",
		"gluster", "ceph", "lustre", "afs", "afpfs", "webdav",
	} {
		if strings.HasPrefix(t, prefix) {
			return true
		}
	}
	return false
}

// looksLikeUNCPath reports whether a path uses Windows UNC syntax or a
// doubled leading slash; such paths are refused on every platform so network
// paths cannot slip through path cleaning.
func looksLikeUNCPath(p string) bool {
	return strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, "//")
}

// nearestExistingAncestor walks up from path until an existing filesystem
// entry (file or directory) is found. Missing paths return os.ErrNotExist
// with context.
func nearestExistingAncestor(path string) (string, error) {
	current := filepath.Clean(path)
	for {
		_, err := os.Stat(current)
		if err == nil {
			return current, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(current)
		if parent == current {
			return "", err
		}
		current = parent
	}
}

// resolveDatastorePath resolves symlinks and Windows junctions in the longest
// existing prefix of absPath so filesystem checks run against the real target
// rather than the path as typed. Non-existent suffixes are preserved so the
// later missing-directory checks still fail closed with ErrStoreIO.
func resolveDatastorePath(absPath string) (string, error) {
	if resolved, err := filepath.EvalSymlinks(absPath); err == nil {
		return resolved, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("%w: resolve datastore path: %v", ErrInvalidConfig, err)
	}

	ancestor, err := nearestExistingAncestor(filepath.Dir(absPath))
	if err != nil {
		return "", fmt.Errorf("%w: locate existing ancestor for datastore path: %v", ErrStoreIO, err)
	}
	resolvedAncestor, err := filepath.EvalSymlinks(ancestor)
	if err != nil {
		return "", fmt.Errorf("%w: resolve ancestor %q: %v", ErrInvalidConfig, ancestor, err)
	}
	rel, err := filepath.Rel(ancestor, absPath)
	if err != nil {
		return "", fmt.Errorf("%w: rebuild datastore path: %v", ErrInvalidConfig, err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: datastore path escapes resolved ancestor", ErrInvalidConfig)
	}
	return filepath.Join(resolvedAncestor, rel), nil
}

// classifyFilesystemProbeError classifies errors from a filesystem type probe
// (for example statfs on macOS). A missing probe path is a store I/O error
// (the parent directory check fails later with ErrStoreIO); any other probe
// failure fails closed as an unverified/network filesystem.
func classifyFilesystemProbeError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: filesystem probe path does not exist: %v", ErrStoreIO, err)
	}
	return fmt.Errorf("%w: cannot verify filesystem type: %v", ErrNetworkFilesystem, err)
}

// samePath compares two cleaned paths, case-insensitively on Windows.
func samePath(a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}
