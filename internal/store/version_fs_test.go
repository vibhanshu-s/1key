package store

import (
	"errors"
	"testing"
)

func TestCheckSQLiteVersion(t *testing.T) {
	accepted := []string{MinSQLiteVersion, "3.54.1", "3.51.10", "4.0.0", " 3.51.3 "}
	for _, v := range accepted {
		if err := checkSQLiteVersion(v); err != nil {
			t.Errorf("checkSQLiteVersion(%q) = %v, want nil", v, err)
		}
	}
	rejected := []string{"", "3.51", "3.51.2", "3.50.4", "3.51.3.1", "3.x.1", "-1.0.0", "3.51.-1"}
	for _, v := range rejected {
		err := checkSQLiteVersion(v)
		if err == nil {
			t.Errorf("checkSQLiteVersion(%q) = nil, want ErrSQLiteVersionUnsupported", v)
			continue
		}
		if !errors.Is(err, ErrSQLiteVersionUnsupported) {
			t.Errorf("checkSQLiteVersion(%q) = %v, want ErrSQLiteVersionUnsupported", v, err)
		}
	}
}

func TestIsNetworkFSType(t *testing.T) {
	network := []string{"nfs", "nfs4", "cifs", "smb3", "smbfs", "9p", "sshfs", "fuse.sshfs", "davfs", "davfs2", "glusterfs", "ceph", "lustre", "afs", "afpfs", "webdav", "NFS4"}
	for _, fs := range network {
		if !isNetworkFSType(fs) {
			t.Errorf("isNetworkFSType(%q) = false, want true", fs)
		}
	}
	local := []string{"", "ext4", "xfs", "btrfs", "tmpfs", "overlay", "apfs", "hfs", "ntfs", "fuseblk", "vfat", "zfs"}
	for _, fs := range local {
		if isNetworkFSType(fs) {
			t.Errorf("isNetworkFSType(%q) = true, want false", fs)
		}
	}
}

func TestLooksLikeUNCPath(t *testing.T) {
	if !looksLikeUNCPath(`\\server\share\1api.db`) || !looksLikeUNCPath("//server/share/1api.db") {
		t.Error("expected UNC paths to be detected")
	}
	if looksLikeUNCPath(`C:\data\1api.db`) || looksLikeUNCPath("/var/lib/1api/1api.db") {
		t.Error("local paths must not be treated as UNC")
	}
}
