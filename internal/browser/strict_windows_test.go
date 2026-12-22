package browser

import (
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func openThreads(t *testing.T, pids []uint32) (all, open int) {
	t.Helper()
	ours := map[uint32]bool{}
	for _, p := range pids {
		ours[p] = true
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(snap)
	te := windows.ThreadEntry32{Size: uint32(unsafe.Sizeof(windows.ThreadEntry32{}))}
	for err = windows.Thread32First(snap, &te); err == nil; err = windows.Thread32Next(snap, &te) {
		if !ours[te.OwnerProcessID] {
			continue
		}
		all++
		for _, right := range []uint32{windows.THREAD_SET_CONTEXT, windows.THREAD_SUSPEND_RESUME, windows.THREAD_SET_THREAD_TOKEN, windows.WRITE_DAC} {
			if h, err := windows.OpenThread(right, false, te.ThreadID); err == nil {
				windows.CloseHandle(h)
				open++
				break
			}
		}
	}
	return all, open
}

// Other programs cannot stop or redirect the browser's threads, and the
// browser still works.
func TestOtherProgramsCannotUseBrowserThreads(t *testing.T) {
	s, _ := site(t)
	p, ctx := open(t)
	if _, err := p.SignIn(ctx, Login{URL: s.URL + "/plain", Username: user, Password: pass}); err != nil {
		t.Fatal(err)
	}
	if err := p.Open(ctx, s.URL+"/home"); err != nil {
		t.Fatal(err)
	}
	all, left := 0, 1
	for i := 0; i < 20 && left > 0; i++ { // a new one may be open for a moment
		time.Sleep(100 * time.Millisecond)
		pids, err := shared.proc.(*winProc).pids()
		if err != nil {
			t.Fatal(err)
		}
		all, left = openThreads(t, pids)
	}
	if left > 0 || all < 20 {
		t.Errorf("%d of %d threads can be used", left, all)
	}
	if mine, usable := openThreads(t, []uint32{windows.GetCurrentProcessId()}); usable != mine {
		t.Errorf("control: only %d of %d threads of an ordinary program can be used", usable, mine)
	}
}

// The browser of the 1Key window loads Microsoft-signed code only.
func TestWindowLoadsOnlyMicrosoftCode(t *testing.T) {
	if findEdge() == "" {
		t.Skip("Edge is not installed")
	}
	b, err := LaunchWindow(Options{ProfileDir: filepath.Join(t.TempDir(), "p"), Headless: true})
	if err != nil {
		t.Fatal(err)
	}
	defer closeBrowser(t, b)
	if !b.Strict() {
		t.Fatal("Edge did not start this way")
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION, false, uint32(b.Pid()))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	const signaturePolicy = 8
	var flags uint32
	if ok, _, err := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessMitigationPolicy").Call(uintptr(h), signaturePolicy, uintptr(unsafe.Pointer(&flags)), 4); ok == 0 {
		t.Fatal(err)
	}
	if flags&1 == 0 {
		t.Errorf("policy is %#x", flags)
	}
}
