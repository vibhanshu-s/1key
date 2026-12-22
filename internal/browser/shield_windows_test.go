//go:build windows

package browser

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func prepareTest() {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		panic(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;0x101401;;;" + tu.User.Sid.String() + ")(A;;0x101401;;;OW)(A;;GA;;;SY)")
	if err != nil {
		panic(err)
	}
	if err := PrepareChildren(sd); err != nil {
		panic(err)
	}
}

func TestOtherProgramsCannotOpenBrowserMemory(t *testing.T) {
	s, _ := site(t)
	p, ctx := open(t)
	if _, err := p.SignIn(ctx, Login{URL: s.URL + "/plain", Username: user, Password: pass}); err != nil {
		t.Fatal(err)
	}
	// Helpers that start later are closed within moments, at every page.
	for _, path := range []string{"/home", "/order", "/plain"} {
		if err := p.Open(ctx, s.URL+path); err != nil {
			t.Fatal(err)
		}
		time.Sleep(1200 * time.Millisecond)
		pids, err := descendants(uint32(shared.Pid()))
		if err != nil || len(pids) < 3 {
			t.Fatalf("%d processes, %v", len(pids), err)
		}
		for _, pid := range pids {
			for _, right := range []uint32{windows.PROCESS_VM_READ, windows.PROCESS_VM_WRITE, windows.PROCESS_CREATE_THREAD, windows.PROCESS_DUP_HANDLE, windows.WRITE_DAC} {
				if h, err := windows.OpenProcess(right, false, pid); err == nil {
					windows.CloseHandle(h)
					t.Errorf("%s: browser process %d can be opened with 0x%X", path, pid, right)
				}
			}
		}
	}
}

// Variables other programs can set must not reach the browser.
func TestBrowserEnvironmentIsOurs(t *testing.T) {
	t.Setenv("SSLKEYLOGFILE", `C:\Users\Public\keys.txt`)
	t.Setenv("CHROME_LOG_FILE", "x")
	t.Setenv("ProgramFiles", t.TempDir())
	for _, v := range childEnv() {
		if strings.HasPrefix(v, "SSLKEYLOGFILE") || strings.HasPrefix(v, "CHROME") {
			t.Errorf("passed on %s", v)
		}
	}
	if shared != nil && !strings.HasPrefix(strings.ToLower(Find()), `c:\program files`) {
		t.Errorf("browser taken from %s", Find())
	}
}

// The strongest attacker the shield cannot stop is one that opened a helper
// process before it was closed. So look at what such a program would find:
// with the shield off, no helper process holds the password after a sign-in.
func TestHelpersNeverHoldThePassword(t *testing.T) {
	if shared == nil {
		t.Skip("no Chromium browser installed")
	}
	b, err := Launch(Options{ProfileDir: filepath.Join(t.TempDir(), "p"), Headless: true, Open: true})
	if err != nil {
		t.Fatal(err)
	}
	defer closeBrowser(t, b)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
	defer cancel()
	s, got := site(t)
	// The right password: with a wrong one this test site prints it back in its
	// reply, and then it is in the page whatever 1Key does (SECURITY.md 1K-28c).
	const secret, name = pass, "marker.user@example.test"
	// As typed, and as it is written in the requests.
	spellings := []string{secret, encodeFor("application/x-www-form-urlencoded", nil, secret), encodeFor("application/json", nil, secret)}
	find := func(path string) (pw, un int) {
		p, err := b.NewPage(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		n := len(got())
		if _, err := p.SignIn(ctx, Login{URL: s.URL + path, Username: name, Password: secret}); err != nil || len(got()) == n || !strings.HasSuffix(got()[n], "|"+secret) {
			t.Fatalf("%s: the website did not get the password: %v", path, err)
		}
		pids, err := descendants(uint32(b.Pid()))
		if err != nil {
			t.Fatal(err)
		}
		for _, pid := range pids[1:] { // [0] is the main process, closed from its first moment
			c := count(t, pid, append(spellings, name)...)
			for _, x := range c[:len(spellings)] {
				if x > 0 {
					pw += x
					t.Logf("%s: %d in %s", path, x, kindOfProcess(pid))
				}
			}
			un += c[len(spellings)]
		}
		return pw, un
	}
	for _, path := range []string{"/plain", "/ext", "/json", "/multi", "/stay"} {
		pw, un := find(path)
		if pw != 0 {
			t.Errorf("%s: password found %d times in helper processes", path, pw)
		}
		if un == 0 { // the search works: the username is typed into the page
			t.Errorf("%s: control search found nothing", path)
		}
	}
}

// count finds text (as UTF-8 and UTF-16) in a process's writable memory.
func count(t *testing.T, pid uint32, texts ...string) []int {
	h, err := windows.OpenProcess(windows.PROCESS_VM_READ|windows.PROCESS_QUERY_INFORMATION, false, pid)
	if err != nil {
		return make([]int, len(texts)) // ended meanwhile
	}
	defer windows.CloseHandle(h)
	return countIn(h, texts...)
}

func countIn(h windows.Handle, texts ...string) []int {
	n := make([]int, len(texts))
	var wide [][]byte
	for _, x := range texts {
		var w []byte
		for _, c := range []byte(x) {
			w = append(w, c, 0)
		}
		wide = append(wide, w)
	}
	var m windows.MemoryBasicInformation
	for at := uintptr(0); windows.VirtualQueryEx(h, at, &m, unsafe.Sizeof(m)) == nil; at = m.BaseAddress + m.RegionSize {
		if m.State != windows.MEM_COMMIT || m.Protect&windows.PAGE_GUARD != 0 || m.Protect&(windows.PAGE_READONLY|windows.PAGE_READWRITE|windows.PAGE_WRITECOPY) == 0 || m.RegionSize > 256<<20 {
			continue
		}
		buf := make([]byte, m.RegionSize)
		var got uintptr
		if windows.ReadProcessMemory(h, m.BaseAddress, &buf[0], m.RegionSize, &got) == nil {
			for i, x := range texts {
				n[i] += bytes.Count(buf[:got], []byte(x)) + bytes.Count(buf[:got], wide[i])
			}
		}
	}
	return n
}

// kindOfProcess names a helper by its --type and --utility-sub-type.
func kindOfProcess(pid uint32) string {
	out, _ := exec.Command("powershell", "-NoProfile", "-Command", fmt.Sprintf("(Get-CimInstance Win32_Process -Filter 'ProcessId=%d').CommandLine", pid)).Output()
	return strings.Join(regexp.MustCompile(`--(?:type|utility-sub-type)=\S+`).FindAllString(string(out), -1), " ")
}

// The same with the shield on, and an attacker that grabs every browser
// process it can the moment it appears and keeps that access. It gets some
// helpers, and finds the username there, but not the password.
func TestEarlyAccessFindsNoPassword(t *testing.T) {
	if shared == nil {
		t.Skip("no Chromium browser installed")
	}
	self := uint32(os.Getpid())
	known := map[uint32]bool{}
	before, err := descendants(self)
	if err != nil {
		t.Fatal(err)
	}
	for _, pid := range before {
		known[pid] = true
	}
	held := map[uint32]windows.Handle{}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			pids, _ := descendants(self)
			for _, pid := range pids {
				if known[pid] || held[pid] != 0 {
					continue
				}
				if h, err := windows.OpenProcess(windows.PROCESS_VM_READ|windows.PROCESS_QUERY_INFORMATION, false, pid); err == nil {
					held[pid] = h
				}
			}
		}
	}()
	b, err := Launch(Options{ProfileDir: filepath.Join(t.TempDir(), "p"), Headless: true})
	if err != nil {
		close(stop)
		t.Fatal(err)
	}
	defer closeBrowser(t, b)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
	defer cancel()
	s, got := site(t)
	const name = "early.user@example.test"
	p, err := b.NewPage(ctx)
	if err == nil {
		_, err = p.SignIn(ctx, Login{URL: s.URL + "/stay", Username: name, Password: pass})
	}
	close(stop)
	<-done
	defer func() {
		for _, h := range held {
			windows.CloseHandle(h)
		}
	}()
	if g := got(); err != nil || len(g) != 1 || g[0] != name+"|"+pass {
		t.Fatalf("%v %v", g, err)
	}
	if held[uint32(b.Pid())] != 0 {
		t.Error("the main process could be opened")
	}
	un := 0
	for pid, h := range held {
		c := countIn(h, pass, encodeFor("application/x-www-form-urlencoded", nil, pass), encodeFor("application/json", nil, pass), name)
		for _, x := range c[:3] {
			if x > 0 {
				t.Errorf("password found %d times in %d (%s)", x, pid, kindOfProcess(pid))
			}
		}
		un += c[3]
	}
	t.Logf("%d processes grabbed early; username found %d times", len(held), un)
	if un == 0 {
		t.Skip("control: this run did not grab the page's process in time")
	}
}
