//go:build windows

package browser

import (
	"errors"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Shield closes the memory and the threads of every process of this browser to
// other programs of the same user. New helper processes and threads appear as
// pages open, so it runs again right before anything secret is typed. It fails
// if any of them stays open. Administrators are not stopped, nor is a program
// that catches a thread in the moment before it is closed: the browser does
// not run if its threads are created closed.
func (b *Browser) Shield() error {
	if childDescriptor == nil || b.open {
		return nil // not configured (tests)
	}
	dacl, _, err := childDescriptor.DACL()
	if err != nil {
		return errShield
	}
	p, ok := b.proc.(*winProc)
	if !ok {
		return errShield
	}
	// One sweep at a time. Two would hand each other's threads out while they
	// are being closed, and Windows then refuses the change.
	b.shieldMu.Lock()
	defer b.shieldMu.Unlock()
	for pass := 0; pass < 2; pass++ {
		pids, err := p.pids()
		if err != nil {
			return errShield
		}
		for _, pid := range pids {
			h, err := windows.OpenProcess(windows.WRITE_DAC, false, pid)
			if err == nil {
				err = windows.SetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
				windows.CloseHandle(h)
				if err != nil {
					return errShield
				}
				continue
			}
			// Already shielded, or ended; anything else is a failure.
			if !errors.Is(err, windows.ERROR_ACCESS_DENIED) && !errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
				return errShield
			}
		}
	}
	pids, err := p.pids()
	if err != nil {
		return errShield
	}
	for _, pid := range pids {
		if shieldThreads(pid) != nil {
			return errShield
		}
	}
	return nil
}

var nextThread = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtGetNextThread")

// threadACL lets others see that a thread exists and wait for it.
var threadACL = sync.OnceValues(func() (*windows.ACL, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	const rights = "0x100800" // THREAD_QUERY_LIMITED_INFORMATION, SYNCHRONIZE
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;" + rights + ";;;" + tu.User.Sid.String() + ")(A;;" + rights + ";;;OW)(A;;GA;;;SY)")
	if err != nil {
		return nil, err
	}
	acl, _, err := sd.DACL()
	return acl, err
})

// shieldThreads closes every thread of a process: one that can be stopped and
// changed runs whatever another program wants.
func shieldThreads(pid uint32) error {
	acl, err := threadACL()
	if err != nil {
		return err
	}
	p, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION, false, pid)
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return nil // ended
	} else if err != nil {
		return err
	}
	defer windows.CloseHandle(p)
	// Windows gives out only threads that still allow this change.
	for last := windows.Handle(0); ; {
		var h windows.Handle
		st, _, _ := nextThread.Call(uintptr(p), uintptr(last), windows.WRITE_DAC, 0, 0, uintptr(unsafe.Pointer(&h)))
		if last != 0 {
			windows.CloseHandle(last)
		}
		switch windows.NTStatus(st) {
		case windows.STATUS_SUCCESS:
		case windows.STATUS_NO_MORE_ENTRIES, windows.STATUS_PROCESS_IS_TERMINATING:
			return nil
		default:
			return windows.NTStatus(st)
		}
		last = h
		if err := windows.SetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
			windows.CloseHandle(h)
			return err
		}
	}
}

var errShield = errors.New("1Key could not protect the browser window from other programs, so nothing was typed")

// startedBefore reports a process that is older than its supposed parent: the
// parent's number was reused, so it is not a child at all.
func startedBefore(child, parent uint32) bool {
	c, ok1 := started(child)
	p, ok2 := started(parent)
	return ok1 && ok2 && c < p
}

func started(pid uint32) (int64, bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return 0, false
	}
	defer windows.CloseHandle(h)
	var c, e, k, u windows.Filetime
	if windows.GetProcessTimes(h, &c, &e, &k, &u) != nil {
		return 0, false
	}
	return c.Nanoseconds(), true
}

func descendants(root uint32) ([]uint32, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	kids := map[uint32][]uint32{}
	pe := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err = windows.Process32First(snap, &pe); err == nil; err = windows.Process32Next(snap, &pe) {
		kids[pe.ParentProcessID] = append(kids[pe.ParentProcessID], pe.ProcessID)
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return nil, err
	}
	out, seen := []uint32{root}, map[uint32]bool{root: true}
	for i := 0; i < len(out); i++ {
		for _, k := range kids[out[i]] {
			if !seen[k] && !startedBefore(k, out[i]) {
				seen[k] = true
				out = append(out, k)
			}
		}
	}
	return out, nil
}

// Children returns the browser processes started directly by process pid.
func Children(pid int) ([]int, error) {
	all, err := descendants(uint32(pid))
	if err != nil {
		return nil, err
	}
	var out []int
	for _, p := range all[1:] {
		out = append(out, int(p))
	}
	return out, nil
}
