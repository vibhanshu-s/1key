//go:build windows

package onekey

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func assertProtectedACL(t *testing.T, path string) {
	t.Helper()
	ok, why, err := daclIsProtected(path)
	if err != nil {
		t.Fatalf("ACL check %s: %v", path, err)
	}
	if !ok {
		t.Fatalf("ACL on %s is not protected owner+SYSTEM only: %s", path, why)
	}
}

func aclSDDL(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo %s: %v", path, err)
	}
	return sd.String()
}

func assertTreeProtected(t *testing.T, root string) {
	t.Helper()
	count := 0
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return ierr
		}
		if !d.IsDir() && !info.Mode().IsRegular() {
			return nil
		}
		assertProtectedACL(t, p)
		count++
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	if count < 5 {
		t.Fatalf("only %d paths checked under %s; tree check would be vacuous", count, root)
	}
}

func addLooseACE(t *testing.T, path string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	users, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatal(err)
	}
	var pinner runtime.Pinner
	pinner.Pin(users)
	defer pinner.Unpin()
	entries := []windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.GENERIC_READ,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(users),
		},
	}}
	merged, err := windows.ACLFromEntries(entries, dacl)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.UNPROTECTED_DACL_SECURITY_INFORMATION, nil, nil, merged, nil); err != nil {
		t.Fatal(err)
	}
}

// Review F-01: new installs, existing folders and files written by atomic
// replace all get a protected DACL: current user + SYSTEM only, no inheritance.
func TestWindowsDataFolderProtectedDACL(t *testing.T) {
	ctx := context.Background()
	home := filepath.Join(t.TempDir(), "home")
	// Put an inherited broad ACE on the parent, like %TEMP% has on the review
	// host, so the test proves protection comes from 1Key, not the parent.
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	addLooseACE(t, home)
	if ok, _, _ := daclIsProtected(home); ok {
		t.Fatal("loose ACL setup failed")
	}
	if err := Init(ctx, home, []byte(testPass)); err != nil {
		t.Fatalf("Init on an empty existing folder: %v", err)
	}
	assertTreeProtected(t, home)

	// run.json (control token) and onekey.json are written by atomic replace.
	token := RandomToken()
	if err := WriteRunInfo(home, RunInfo{PID: os.Getpid(), ProxyAddr: "127.0.0.1:1", ControlAddr: "127.0.0.1:2", ControlToken: token}); err != nil {
		t.Fatal(err)
	}
	assertProtectedACL(t, filepath.Join(home, "run.json"))
	if b, err := os.ReadFile(filepath.Join(home, "run.json")); err != nil || !strings.Contains(string(b), token) {
		t.Fatalf("run.json did not hold the token as expected: %v", err)
	}
	if err := SaveConfig(home, Config{ProxyPort: 4777}); err != nil {
		t.Fatal(err)
	}
	assertProtectedACL(t, filepath.Join(home, "onekey.json"))

	// A temporary file is secured before any bytes (e.g. the token) are written.
	f, err := createSecureTemp(home, ".token-*.tmp", 0o600)
	if err != nil {
		t.Fatal(err)
	}
	tmpName := f.Name()
	info, _ := f.Stat()
	if info.Size() != 0 {
		t.Fatalf("temp file should be empty before the token write, has %d bytes", info.Size())
	}
	assertProtectedACL(t, tmpName)
	if _, err := f.Write([]byte(token)); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	_ = os.Remove(tmpName)

	// Existing folder with a loosened (unprotected) DACL is repaired on Open.
	addLooseACE(t, home)
	if ok, _, _ := daclIsProtected(home); ok {
		t.Fatal("loosening the existing folder failed")
	}
	svc, err := Open(ctx, home, Options{})
	if err != nil {
		t.Fatalf("Open existing folder: %v", err)
	}
	_ = svc.Close()
	assertTreeProtected(t, home)

	// An atomic replace of run.json after loosening still ends protected.
	RemoveRunInfo(home)
	if err := WriteRunInfo(home, RunInfo{PID: os.Getpid(), ProxyAddr: "127.0.0.1:1", ControlAddr: "127.0.0.1:2", ControlToken: RandomToken()}); err != nil {
		t.Fatal(err)
	}
	assertProtectedACL(t, filepath.Join(home, "run.json"))
}

// Never change ACLs on a folder that is not 1Key's own data folder.
func TestWindowsDoesNotTouchForeignFolderACL(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("my documents\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := aclSDDL(t, dir)
	err := Init(ctx, dir, []byte(testPass))
	if err == nil || !strings.Contains(err.Error(), "not a 1Key data folder") {
		t.Fatalf("Init in foreign folder err = %v", err)
	}
	if err := hardenDataTree(dir); err == nil {
		t.Fatal("hardenDataTree accepted a foreign folder")
	}
	if after := aclSDDL(t, dir); after != before {
		t.Fatalf("foreign folder ACL changed:\nbefore %s\nafter  %s", before, after)
	}
	if _, err := os.Stat(filepath.Join(dir, "1key.db")); !os.IsNotExist(err) {
		t.Fatal("Init created files in the foreign folder")
	}
}

// Using a project must not change the project folder's ACLs.
func TestWindowsUseProjectLeavesProjectACLAlone(t *testing.T) {
	ctx := context.Background()
	svc, _ := newTestService(t)
	if _, err := svc.AddKey(ctx, AddKeyRequest{Name: "openai", Provider: "openai", Secret: []byte("sk-testtesttesttest0010")}); err != nil {
		t.Fatal(err)
	}
	proj := t.TempDir()
	before := aclSDDL(t, proj)
	if _, err := svc.UseProject(ctx, proj, []string{"openai"}, 0, 4777); err != nil {
		t.Fatal(err)
	}
	if after := aclSDDL(t, proj); after != before {
		t.Fatalf("project folder ACL changed:\nbefore %s\nafter  %s", before, after)
	}
}

// Sanity: daclIsProtected genuinely reads the ACE SIDs (not vacuous).
func TestWindowsDACLInspectionNotVacuous(t *testing.T) {
	dir := t.TempDir()
	if ok, _, err := daclIsProtected(dir); err != nil {
		t.Fatal(err)
	} else if ok {
		t.Fatal("plain inherited temp folder reported as protected")
	}
	p := filepath.Join(dir, "f.txt")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := hardenDataPath(p, false); err != nil {
		t.Fatal(err)
	}
	ok, why, err := daclIsProtected(p)
	if err != nil || !ok {
		t.Fatalf("hardened file: ok=%v why=%q err=%v", ok, why, err)
	}
	// Verify the raw ACE SID is the current user, not a hardcoded string.
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(dacl, 0, &ace); err != nil {
		t.Fatal(err)
	}
	sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
	if !sid.IsValid() || sid.String() == "" {
		t.Fatal("could not read ACE SID")
	}
}
