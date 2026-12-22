//go:build windows

package onekey

import (
	"errors"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

var errProtect = errors.New("1Key could not protect its memory from other programs, so it did not start")

// ProtectProcess stops other non-administrator programs, including ones run
// by the same user, from opening this process to read or change its memory.
// The process, its threads and its security token get access lists that allow only "who are
// you", "wait" and "terminate". The OWNER RIGHTS entry removes the owner's
// usual right to simply rewrite them.
//
// Limits (docs/SECURITY.md): administrators can bypass any access list, and
// a program that already held a handle (such as the one that launched 1Key)
// keeps it.
//
// Call it once, before any secret is read, and only in commands that start
// no other program: new threads AND child processes inherit the list.
func ProtectProcess() error {
	user, _, err := currentUserAndSystem()
	if err != nil {
		return errProtect
	}
	owner, err := windows.CreateWellKnownSid(windows.WinCreatorOwnerRightsSid)
	if err != nil {
		return errProtect
	}
	var pin runtime.Pinner
	pin.Pin(user)
	pin.Pin(owner)
	defer pin.Unpin()
	build := func(rights windows.ACCESS_MASK) (*windows.ACL, error) {
		var es []windows.EXPLICIT_ACCESS
		for _, sid := range []*windows.SID{user, owner} {
			es = append(es, windows.EXPLICIT_ACCESS{AccessPermissions: rights, AccessMode: windows.GRANT_ACCESS,
				Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_USER, TrusteeValue: windows.TrusteeValueFromSID(sid)}})
		}
		return windows.ACLFromEntries(es, nil)
	}
	// Query is needed by Stop-Process and Task Manager; it gives no access to memory.
	procACL, err := build(windows.PROCESS_QUERY_INFORMATION | windows.PROCESS_QUERY_LIMITED_INFORMATION | windows.PROCESS_TERMINATE | windows.SYNCHRONIZE)
	if err != nil {
		return errProtect
	}
	threadACL, err := build(windows.THREAD_QUERY_LIMITED_INFORMATION | windows.SYNCHRONIZE)
	if err != nil {
		return errProtect
	}
	tokenACL, err := build(windows.TOKEN_QUERY)
	if err != nil {
		return errProtect
	}
	const what = windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
	// Order matters: lock the process and its security token first, or another
	// program could undo the thread default set below.
	if err := windows.SetSecurityInfo(windows.CurrentProcess(), windows.SE_KERNEL_OBJECT, what, nil, nil, procACL, nil); err != nil {
		return errProtect
	}
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_DEFAULT|windows.TOKEN_QUERY|windows.WRITE_DAC, &tok); err != nil {
		return errProtect
	}
	defer tok.Close()
	if err := windows.SetSecurityInfo(windows.Handle(tok), windows.SE_KERNEL_OBJECT, what, nil, nil, tokenACL, nil); err != nil {
		return errProtect
	}
	// Threads created from now on.
	def := struct{ acl *windows.ACL }{threadACL}
	if err := windows.SetTokenInformation(tok, windows.TokenDefaultDacl, (*byte)(unsafe.Pointer(&def)), uint32(unsafe.Sizeof(def))); err != nil {
		return errProtect
	}
	// Threads that already exist. The second pass catches any that was being
	// created while the default changed.
	for i := 0; i < 2; i++ {
		if err := protectThreads(threadACL, what); err != nil {
			return errProtect
		}
	}
	return nil
}

func protectThreads(acl *windows.ACL, what windows.SECURITY_INFORMATION) error {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(snap)
	te := windows.ThreadEntry32{Size: uint32(unsafe.Sizeof(windows.ThreadEntry32{}))}
	self := windows.GetCurrentProcessId()
	seen := 0
	for err = windows.Thread32First(snap, &te); err == nil; err = windows.Thread32Next(snap, &te) {
		if te.OwnerProcessID != self {
			continue
		}
		seen++
		h, oerr := windows.OpenThread(windows.WRITE_DAC, false, te.ThreadID)
		if errors.Is(oerr, windows.ERROR_ACCESS_DENIED) || errors.Is(oerr, windows.ERROR_INVALID_PARAMETER) {
			continue // already protected, or the thread has ended
		}
		if oerr != nil {
			return oerr
		}
		serr := windows.SetSecurityInfo(h, windows.SE_KERNEL_OBJECT, what, nil, nil, acl, nil)
		windows.CloseHandle(h)
		if serr != nil {
			return serr
		}
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) || seen == 0 {
		return errProtect
	}
	return nil
}

// ChildDescriptor is the access list for browser processes 1Key starts:
// other programs of the same user may see and end them, not open their
// memory.
func ChildDescriptor() (*windows.SECURITY_DESCRIPTOR, error) {
	user, _, err := currentUserAndSystem()
	if err != nil {
		return nil, errProtect
	}
	// 0x101401: query, query limited, terminate, synchronize.
	return windows.SecurityDescriptorFromString("D:P(A;;0x101401;;;" + user.String() + ")(A;;0x101401;;;OW)(A;;GA;;;SY)")
}

// ProtectMCP is ProtectProcess for `1key mcp`.
func ProtectMCP() error { return ProtectProcess() }
