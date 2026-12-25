//go:build windows

package browser

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Find returns an installed Chromium browser in a folder only administrators
// can change, or "".
func Find() string { return firstFile(candidates()) }

// findEdge is Edge, if installed.
func findEdge() string {
	for _, p := range candidates() {
		if strings.EqualFold(filepath.Base(p), "msedge.exe") && firstFile([]string{p}) != "" {
			return p
		}
	}
	return ""
}

func candidates() []string {
	// From Windows itself: environment variables can be set by any program.
	var c []string
	for _, id := range []*windows.KNOWNFOLDERID{windows.FOLDERID_ProgramFiles, windows.FOLDERID_ProgramFilesX86} {
		root, err := windows.KnownFolderPath(id, 0)
		if err != nil || root == "" {
			continue
		}
		c = append(c, filepath.Join(root, `Google\Chrome\Application\chrome.exe`), filepath.Join(root, `Microsoft\Edge\Application\msedge.exe`),
			filepath.Join(root, `BraveSoftware\Brave-Browser\Application\brave.exe`))
	}
	return c
}

// winProc is the browser with its helpers. All of them are in one job, which
// Windows ends with its last handle: whatever happens to 1Key, no browser
// stays behind signed in to a website.
type winProc struct {
	h   windows.Handle // the main process, until Wait returns
	pid int
	mu  sync.Mutex
	job windows.Handle // 0 once everything has ended
}

// Wait returns once the browser has ended, and ends helpers that have not.
func (p *winProc) Wait() error {
	_, err := windows.WaitForSingleObject(p.h, windows.INFINITE)
	p.mu.Lock()
	_ = windows.TerminateJobObject(p.job, 0)
	p.mu.Unlock()
	// Ending takes a moment; until then files stay open.
	for end := time.Now().Add(endWait); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if left, err := p.list(); err == nil && len(left) == 0 || errors.Is(err, ErrClosed) {
			break
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	_ = windows.CloseHandle(p.job)
	_ = windows.CloseHandle(p.h)
	p.job, p.h = 0, 0
	return err
}

// listWait is how long pids waits for a complete list.
const listWait = time.Second

// pids lists every process of the browser. Windows keeps the list, so no
// process can be missing from it or be there by accident. While a process is
// just starting or ending it is counted but not listed yet; such a list is
// incomplete, so it is read again, and never used.
func (p *winProc) pids() ([]uint32, error) {
	for end := time.Now().Add(listWait); ; time.Sleep(time.Millisecond) {
		if l, err := p.list(); !errors.Is(err, errShield) || time.Now().After(end) {
			return l, err
		}
	}
}

func (p *winProc) list() ([]uint32, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.job == 0 {
		return nil, ErrClosed
	}
	var l struct {
		Assigned, Listed uint32
		IDs              [1024]uintptr
	}
	const basicProcessIDList = 3
	if err := windows.QueryInformationJobObject(p.job, basicProcessIDList, uintptr(unsafe.Pointer(&l)), uint32(unsafe.Sizeof(l)), nil); err != nil {
		return nil, err
	}
	if l.Listed < l.Assigned {
		return nil, errShield
	}
	out := make([]uint32, l.Listed)
	for i := range out {
		out[i] = uint32(l.IDs[i])
	}
	return out, nil
}

// closeGrace is zero: the whole job ends at once.
const closeGrace = 0

func newJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	var l windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	l.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&l)), uint32(unsafe.Sizeof(l))); err != nil {
		_ = windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}

// Kill ends the browser with all its helpers.
func (p *winProc) Kill() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.job == 0 {
		return nil
	}
	return windows.TerminateJobObject(p.job, 0)
}

func (p *winProc) Pid() int { return p.pid }

// How the browser is created so that other programs of the same user cannot
// open its memory. Its threads are closed by Shield, moments after they start.
var childToken windows.Token
var childDescriptor *windows.SECURITY_DESCRIPTOR

// PrepareChildren must run before the calling process locks its own token:
// it keeps an ordinary copy for the browser, and sets the access list the
// browser process is created with (nil: default).
func PrepareChildren(sd *windows.SECURITY_DESCRIPTOR) error {
	var cur windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY, &cur); err != nil {
		return err
	}
	defer cur.Close()
	const rights = windows.TOKEN_ASSIGN_PRIMARY | windows.TOKEN_DUPLICATE | windows.TOKEN_QUERY | windows.TOKEN_ADJUST_DEFAULT | windows.TOKEN_ADJUST_SESSIONID
	if err := windows.DuplicateTokenEx(cur, rights, nil, windows.SecurityImpersonation, windows.TokenPrimary, &childToken); err != nil {
		return err
	}
	childDescriptor = sd
	return nil
}

// childEnv is the browser's whole environment. Nothing is passed on from
// ours: any program can set variables such as SSLKEYLOGFILE, which makes a
// browser write down what its encrypted connections contain.
func childEnv() []string {
	root, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		root = `C:\Windows`
	}
	env := []string{"SystemRoot=" + root, "windir=" + root, "SystemDrive=" + filepath.VolumeName(root), "PATH=" + root + `\System32;` + root,
		"NUMBER_OF_PROCESSORS=" + strconv.Itoa(runtime.NumCPU())}
	for name, id := range map[string]*windows.KNOWNFOLDERID{"USERPROFILE": windows.FOLDERID_Profile, "LOCALAPPDATA": windows.FOLDERID_LocalAppData, "APPDATA": windows.FOLDERID_RoamingAppData,
		"ProgramData": windows.FOLDERID_ProgramData, "ProgramFiles": windows.FOLDERID_ProgramFiles, "ProgramFiles(x86)": windows.FOLDERID_ProgramFilesX86} {
		if p, err := windows.KnownFolderPath(id, 0); err == nil {
			env = append(env, name+"="+p)
			if name == "LOCALAPPDATA" {
				env = append(env, "TEMP="+p+`\Temp`, "TMP="+p+`\Temp`)
			}
		}
	}
	return env
}

// privatePipe makes an unnamed pipe with its own access list. os.Pipe would
// use the process default, which 1Key has closed to everyone, itself included.
func privatePipe() (r, w *os.File, err error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, nil, err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;" + tu.User.Sid.String() + ")")
	if err != nil {
		return nil, nil, err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	var hr, hw windows.Handle
	if err := windows.CreatePipe(&hr, &hw, sa, 1<<16); err != nil {
		return nil, nil, err
	}
	return os.NewFile(uintptr(hr), "browser-read"), os.NewFile(uintptr(hw), "browser-write"), nil
}

func start(exe string, args []string, open, strict bool) (process, io.ReadCloser, io.WriteCloser, error) {
	return StartPrivate(exe, func(in, out uintptr) []string {
		return append([]string{"--remote-debugging-pipe", fmt.Sprintf("--remote-debugging-io-pipes=%d,%d", in, out)}, args...)
	}, open, strict)
}

// TestDesktop, for tests only, is the desktop windows open on: one the user does not see.
var TestDesktop string

// microsoftSignedOnly is a promise Windows keeps for a process: it loads code
// only from files Microsoft signed, so no other program can put its own code
// into it, for example with SetWindowsHookEx. Only Edge runs with it.
const microsoftSignedOnly = uint64(1) << 44 // PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON

// StartPrivate starts a program that talks to 1Key over two unnamed pipes.
// args gets the program's ends of them. Other programs cannot open its memory
// (unless open, for tests), and it ends with 1Key.
func StartPrivate(exe string, args func(in, out uintptr) []string, open, strict bool) (p process, r io.ReadCloser, w io.WriteCloser, err error) {
	inR, inW, err := privatePipe() // 1Key -> program
	if err != nil {
		return nil, nil, nil, err
	}
	defer inR.Close()
	outR, outW, err := privatePipe() // program -> 1Key
	if err != nil {
		inW.Close()
		return nil, nil, nil, err
	}
	defer outW.Close()
	pr, err := spawn(exe, args(inR.Fd(), outW.Fd()), []windows.Handle{windows.Handle(inR.Fd()), windows.Handle(outW.Fd())}, open, strict)
	if err != nil {
		inW.Close()
		outR.Close()
		return nil, nil, nil, err
	}
	return pr, outR, inW, nil
}

func spawn(exe string, args []string, inherit []windows.Handle, open, strict bool) (*winProc, error) {
	for _, h := range inherit {
		if err := windows.SetHandleInformation(h, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
			return nil, err
		}
	}
	al, err := windows.NewProcThreadAttributeList(2)
	if err != nil {
		return nil, err
	}
	defer al.Delete()
	if err := al.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&inherit[0]), uintptr(len(inherit))*unsafe.Sizeof(inherit[0])); err != nil {
		return nil, err
	}
	policy := new(uint64)
	if *policy = microsoftSignedOnly; strict {
		if err := al.Update(windows.PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, unsafe.Pointer(policy), unsafe.Sizeof(*policy)); err != nil {
			return nil, err
		}
	}
	app, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return nil, err
	}
	line, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(append([]string{exe}, args...)))
	if err != nil {
		return nil, err
	}
	var env []uint16
	for _, v := range childEnv() {
		u, err := windows.UTF16FromString(v)
		if err != nil {
			return nil, err
		}
		env = append(env, u...)
	}
	env = append(env, 0)
	var sa *windows.SecurityAttributes
	if childDescriptor != nil && !open {
		sa = &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: childDescriptor}
	}
	job, err := newJob()
	if err != nil {
		return nil, err
	}
	si := windows.StartupInfoEx{ProcThreadAttributeList: al.List()}
	si.Cb = uint32(unsafe.Sizeof(si))
	if TestDesktop != "" {
		if si.Desktop, err = windows.UTF16PtrFromString(TestDesktop); err != nil {
			return nil, err
		}
	}
	var pi windows.ProcessInformation
	// It starts frozen and runs only once it is in the job, so that every
	// helper it ever starts is in it too.
	err = windows.CreateProcessAsUser(childToken, app, line, sa, sa, true,
		windows.EXTENDED_STARTUPINFO_PRESENT|windows.CREATE_UNICODE_ENVIRONMENT|windows.CREATE_SUSPENDED|windows.CREATE_NO_WINDOW, &env[0], nil, &si.StartupInfo, &pi)
	runtime.KeepAlive(inherit)
	runtime.KeepAlive(policy)
	if err != nil {
		_ = windows.CloseHandle(job)
		return nil, err
	}
	defer windows.CloseHandle(pi.Thread)
	if err = windows.AssignProcessToJobObject(job, pi.Process); err == nil {
		_, err = windows.ResumeThread(pi.Thread)
	}
	if err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		_ = windows.CloseHandle(pi.Process)
		_ = windows.CloseHandle(job)
		return nil, err
	}
	return &winProc{h: pi.Process, pid: int(pi.ProcessId), job: job}, nil
}

// StartConsole starts a program of the user in a console window of its own. It
// is an ordinary program: it does not inherit 1Key's protection, which would
// break what it starts, and it goes on when 1Key ends.
func StartConsole(exe string, args []string, dir, title string, hidden bool, more []string) error {
	flags := uint32(windows.CREATE_NEW_CONSOLE)
	if hidden {
		flags = windows.CREATE_NO_WINDOW
	}
	// It gets our variables and more, as from any terminal.
	env, err := block(append(os.Environ(), more...))
	if err != nil {
		return err
	}
	h, err := startPlain(exe, args, dir, title, flags|windows.CREATE_UNICODE_ENVIRONMENT, env)
	if err != nil {
		return err
	}
	return windows.CloseHandle(h)
}

// block is an environment as Windows wants it. The last of two values counts.
func block(kvs []string) (*uint16, error) {
	vars := map[string]string{}
	for _, kv := range kvs {
		if name, _, ok := strings.Cut(kv, "="); ok && name != "" {
			vars[strings.ToUpper(name)] = kv
		}
	}
	var env []uint16
	for _, n := range slices.Sorted(maps.Keys(vars)) {
		v, err := windows.UTF16FromString(vars[n])
		if err != nil {
			return nil, err
		}
		env = append(env, v...)
	}
	env = append(env, 0)
	return &env[0], nil
}

// StartApp starts 1Key's window app so that it lives on when this program and
// whoever started it end. An agent may have been given only some of the user's
// variables, or run in a job that ends all of its programs with it.
func StartApp(exe string) error {
	env, err := block(append(childEnv(), os.Environ()...)) // ours count, where both have one
	if err != nil {
		return err
	}
	const flags = windows.CREATE_NO_WINDOW | windows.CREATE_UNICODE_ENVIRONMENT
	h, err := startPlain(exe, []string{"app"}, filepath.Dir(exe), "1Key", flags|windows.CREATE_BREAKAWAY_FROM_JOB, env)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) { // that job does not let its programs go
		h, err = startPlain(exe, []string{"app"}, filepath.Dir(exe), "1Key", flags, env)
	}
	if err != nil {
		return err
	}
	return windows.CloseHandle(h)
}

// RunHidden runs a program without a window and waits for it. It returns nil if
// the program ended well.
func RunHidden(ctx context.Context, exe string, args ...string) error {
	h, err := startPlain(exe, args, filepath.Dir(exe), "1Key", windows.CREATE_NO_WINDOW, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	for {
		ev, err := windows.WaitForSingleObject(h, 50)
		if err != nil {
			return err
		}
		if ev == windows.WAIT_OBJECT_0 {
			break
		}
		if ctx.Err() != nil {
			_ = windows.TerminateProcess(h, 1)
			_, _ = windows.WaitForSingleObject(h, 5000)
			return ctx.Err()
		}
	}
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("it ended with %d", code)
	}
	return nil
}

// startPlain starts a program without 1Key's protection, and passes no handle
// on: an agent's pipes must not stay open with what it starts.
func startPlain(exe string, args []string, dir, title string, flags uint32, env *uint16) (windows.Handle, error) {
	app, err1 := windows.UTF16PtrFromString(exe)
	line, err2 := windows.UTF16PtrFromString(windows.ComposeCommandLine(append([]string{exe}, args...)))
	at, err3 := windows.UTF16PtrFromString(dir)
	name, err4 := windows.UTF16PtrFromString(title)
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		return 0, err
	}
	si := windows.StartupInfo{Title: name}
	si.Cb = uint32(unsafe.Sizeof(si))
	if TestDesktop != "" {
		var err error
		if si.Desktop, err = windows.UTF16PtrFromString(TestDesktop); err != nil {
			return 0, err
		}
	}
	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(childToken, app, line, nil, nil, false, flags, env, at, &si, &pi); err != nil {
		return 0, err
	}
	_ = windows.CloseHandle(pi.Thread)
	return pi.Process, nil
}
