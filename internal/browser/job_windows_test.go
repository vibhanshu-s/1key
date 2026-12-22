package browser

import (
	"os/exec"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The browser and its helpers end with the job, without being asked to.
func TestHelpersEndWithBrowser(t *testing.T) {
	if Find() == "" {
		t.Skip("no Chromium browser installed")
	}
	b, err := Launch(Options{ProfileDir: filepath.Join(t.TempDir(), "p"), Headless: true})
	if err != nil {
		t.Fatal(err)
	}
	defer closeBrowser(t, b)
	kids, err := Children(b.Pid())
	if err != nil || len(kids) == 0 {
		t.Fatalf("no helpers: %v", err)
	}
	job := b.proc.(*winProc).job
	var hs []windows.Handle
	for _, pid := range append(kids, b.Pid()) {
		h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
		if err != nil {
			continue // closed to other programs, or already gone
		}
		defer windows.CloseHandle(h)
		hs = append(hs, h)
		var in bool
		if err := isInJob(h, job, &in); err != nil || !in {
			t.Errorf("process %d is outside the job: %v", pid, err)
		}
	}
	if len(hs) == 0 {
		t.Fatal("could not look at any process")
	}
	if err := windows.TerminateJobObject(job, 0); err != nil {
		t.Fatal(err)
	}
	for _, h := range hs {
		if s, err := windows.WaitForSingleObject(h, 20000); err != nil || s != windows.WAIT_OBJECT_0 {
			t.Error("a browser process kept running")
		}
	}
	select {
	case <-b.Done():
	case <-time.After(20 * time.Second):
		t.Error("the end was not noticed")
	}
}

func isInJob(p, job windows.Handle, in *bool) error {
	var r int32
	ok, _, err := windows.NewLazySystemDLL("kernel32.dll").NewProc("IsProcessInJob").Call(uintptr(p), uintptr(job), uintptr(unsafe.Pointer(&r)))
	if ok == 0 {
		return err
	}
	*in = r != 0
	return nil
}

// Windows itself ends whatever is in the job when 1Key's handle goes, as it
// does when 1Key crashes. A program that would run on is used for this: a
// browser also ends by itself when it loses 1Key.
func TestJobEndsWithItsHandle(t *testing.T) {
	job, err := newJob()
	if err != nil {
		t.Fatal(err)
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(filepath.Join(sys, "ping.exe"), "-n", "120", "127.0.0.1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill() }()
	if err := cmd.Process.WithHandle(func(h uintptr) { err = windows.AssignProcessToJobObject(job, windows.Handle(h)) }); err != nil {
		t.Fatal(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() { _ = cmd.Wait(); close(ended) }()
	_ = windows.CloseHandle(job)
	select {
	case <-ended:
	case <-time.After(20 * time.Second):
		t.Fatal("it ran on")
	}
}
