package onekey

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// TestHardenHelper loads the DLL it is told to, protected or not.
func TestHardenHelper(t *testing.T) {
	dll := os.Getenv("ONEKEY_LOAD")
	if dll == "" {
		t.Skip("helper only")
	}
	if os.Getenv("ONEKEY_HARDEN") != "" && KeepForeignCodeOut() != nil {
		os.Exit(3)
	}
	if _, err := windows.LoadLibrary(dll); err != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

func TestForeignCodeStaysOut(t *testing.T) {
	// A DLL that Windows can load, but which Microsoft did not sign like this.
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(sys, "version.dll"))
	if err != nil {
		t.Skip(err)
	}
	at := bytes.Index(b, []byte("This program cannot"))
	if at < 0 {
		t.Skip("another kind of file")
	}
	b[at] = 't'
	dll := filepath.Join(t.TempDir(), "foreign.dll")
	if err := os.WriteFile(dll, b, 0o600); err != nil {
		t.Fatal(err)
	}
	load := func(dll, harden string) error {
		cmd := exec.Command(os.Args[0], "-test.run=^TestHardenHelper$")
		cmd.Env = append(os.Environ(), "ONEKEY_LOAD="+dll, "ONEKEY_HARDEN="+harden)
		return cmd.Run()
	}
	if err := load(dll, ""); err != nil {
		t.Fatalf("control: it cannot be loaded at all: %v", err)
	}
	if ee, ok := load(dll, "1").(*exec.ExitError); !ok || ee.ExitCode() != 1 {
		t.Fatal("code that Microsoft did not sign came in")
	}
	if err := load("version.dll", "1"); err != nil {
		t.Fatalf("Windows' own code must still work: %v", err)
	}
}

// TestClipboardHelper has a clipboard of its own: that of a new window
// station. The clipboard of whoever runs the tests is never touched.
func TestClipboardHelper(t *testing.T) {
	if os.Getenv("ONEKEY_CLIP") == "" {
		t.Skip("helper only")
	}
	const all = 0x37F | windows.READ_CONTROL
	st, _, err := clipUser.NewProc("CreateWindowStationW").Call(0, 0, all, 0)
	if st == 0 {
		t.Log("no window station:", err)
		os.Exit(7)
	}
	if r, _, err := clipUser.NewProc("SetProcessWindowStation").Call(st); r == 0 {
		t.Log("no window station:", err)
		os.Exit(7)
	}
	if err := CopyPrivately("AAAA-BBBB\nCCCC", 400*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"} {
		n, _ := windows.UTF16PtrFromString(name)
		f, _, _ := clipUser.NewProc("RegisterClipboardFormatW").Call(uintptr(unsafe.Pointer(n)))
		if r, _, _ := clipUser.NewProc("IsClipboardFormatAvailable").Call(f); r == 0 {
			t.Errorf("Windows is not told: %s", name)
		}
	}
	if h, err := ClipboardHolds("AAAA-BBBB", true); err != nil || h {
		t.Errorf("a part was taken for the whole: %v %v", h, err)
	}
	if h, err := ClipboardHolds("AAAA-BBBB\nCCCC", false); err != nil || !h {
		t.Errorf("not copied: %v %v", h, err)
	}
	time.Sleep(900 * time.Millisecond)
	if h, err := ClipboardHolds("AAAA-BBBB\nCCCC", false); err != nil || h {
		t.Errorf("it is still there: %v %v", h, err)
	}
	// What the user copied since then stays.
	_ = CopyPrivately("ours", 300*time.Millisecond)
	_ = CopyPrivately("theirs", time.Hour)
	time.Sleep(700 * time.Millisecond)
	if h, _ := ClipboardHolds("theirs", true); !h {
		t.Error("something copied later was taken out")
	}
	if h, _ := ClipboardHolds("theirs", false); h {
		t.Error("it was not emptied")
	}
}

func TestPrivateClipboard(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestClipboardHelper$", "-test.v")
	cmd.Env = append(os.Environ(), "ONEKEY_CLIP=1")
	out, err := cmd.CombinedOutput()
	if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 7 {
		t.Skipf("%s", out)
	}
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
