//go:build windows

package onekey

import (
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// protectedACL returns a protected DACL containing only the current user and
// SYSTEM. Inheritance flags are set for directories so new children inherit
// only these two ACEs.
func protectedACL(user, system *windows.SID, isDir bool) (*windows.ACL, error) {
	var pinner runtime.Pinner
	pinner.Pin(user)
	pinner.Pin(system)
	defer pinner.Unpin()
	inherit := uint32(windows.NO_INHERITANCE)
	if isDir {
		inherit = uint32(windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT)
	}
	entries := []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       inherit,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(user),
			},
		},
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       inherit,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(system),
			},
		},
	}
	return windows.ACLFromEntries(entries, nil)
}

func currentUserAndSystem() (*windows.SID, *windows.SID, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, nil, err
	}
	user, err := tu.User.Sid.Copy()
	if err != nil {
		return nil, nil, err
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, nil, err
	}
	return user, system, nil
}

// hardenDataPath sets a protected DACL on path: current user + SYSTEM only,
// no inherited ACEs. It never touches an object outside 1Key's data folder
// (callers guard with checkOwnDataDir and only pass paths inside it).
func hardenDataPath(path string, isDir bool) error {
	user, system, err := currentUserAndSystem()
	if err != nil {
		return err
	}
	acl, err := protectedACL(user, system, isDir)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, acl, nil,
	)
}

// createSecureTemp creates the temporary file and applies the protected DACL
// before returning it, so secret bytes are never written into a file that
// another local account can read.
func createSecureTemp(dir, pattern string, perm os.FileMode) (*os.File, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return nil, err
	}
	_ = perm // Windows ignores Unix modes; the DACL is what matters.
	name := f.Name()
	if err := hardenDataPath(name, false); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return nil, fmt.Errorf("secure temp file: %w", err)
	}
	return f, nil
}

// daclIsProtected reports whether path has a protected DACL with exactly the
// current user and SYSTEM and no inherited ACEs. Used by tests and doctor-like
// checks.
func daclIsProtected(path string) (bool, string, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, "", err
	}
	control, _, err := sd.Control()
	if err != nil {
		return false, "", err
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		return false, "DACL is not protected (inherits from parent)", nil
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return false, "", err
	}
	user, system, err := currentUserAndSystem()
	if err != nil {
		return false, "", err
	}
	if dacl.AceCount < 2 {
		return false, fmt.Sprintf("expected at least 2 ACEs, found %d", dacl.AceCount), nil
	}
	seenUser, seenSystem := false, false
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return false, "", err
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return false, fmt.Sprintf("unexpected ACE type %d", ace.Header.AceType), nil
		}
		if ace.Header.AceFlags&windows.INHERITED_ACE != 0 {
			return false, "ACE is inherited", nil
		}
		if ace.Mask == 0 {
			return false, "empty access mask", nil
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		switch {
		case sid.Equals(user):
			seenUser = true
		case sid.Equals(system):
			seenSystem = true
		default:
			return false, "unexpected SID " + sid.String(), nil
		}
	}
	if !seenUser || !seenSystem {
		return false, "missing current user or SYSTEM ACE", nil
	}
	return true, "", nil
}
