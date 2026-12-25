package ptytest

import (
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Program runs in a terminal of its own.
type Program struct {
	*Screen
	Keys io.Writer // what the person types
	con  windows.Handle
	proc windows.Handle
	done chan error
}

// Start runs exe with args in a new terminal.
func Start(cols, rows int, env []string, exe string, args ...string) (*Program, error) {
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	var con windows.Handle
	if err := windows.CreatePseudoConsole(windows.Coord{X: int16(cols), Y: int16(rows)}, windows.Handle(inR.Fd()), windows.Handle(outW.Fd()), 0, &con); err != nil {
		return nil, err
	}
	inR.Close()
	outW.Close()
	list, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return nil, err
	}
	defer list.Delete()
	if err := list.Update(windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, *(*unsafe.Pointer)(unsafe.Pointer(&con)), unsafe.Sizeof(con)); err != nil {
		return nil, err
	}
	si := windows.StartupInfoEx{ProcThreadAttributeList: list.List()}
	si.Cb, si.Flags = uint32(unsafe.Sizeof(si)), windows.STARTF_USESTDHANDLES
	line, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(append([]string{exe}, args...)))
	if err != nil {
		return nil, err
	}
	block := windows.StringToUTF16(strings.Join(env, "\x01") + "\x01")
	for i, c := range block {
		if c == 1 {
			block[i] = 0
		}
	}
	var pi windows.ProcessInformation
	if err := windows.CreateProcess(nil, line, nil, nil, false, windows.EXTENDED_STARTUPINFO_PRESENT|windows.CREATE_UNICODE_ENVIRONMENT, &block[0], nil, &si.StartupInfo, &pi); err != nil {
		return nil, err
	}
	windows.CloseHandle(pi.Thread)
	p := &Program{Screen: NewScreen(cols, rows), Keys: inW, con: con, proc: pi.Process, done: make(chan error, 1)}
	go func() { _, _ = io.Copy(p.Screen, outR) }()
	go func() {
		_, _ = windows.WaitForSingleObject(pi.Process, syscall.INFINITE)
		var code uint32
		_ = windows.GetExitCodeProcess(pi.Process, &code)
		if code != 0 {
			p.done <- fmt.Errorf("exit status %d", code)
			return
		}
		p.done <- nil
	}()
	return p, nil
}

// Done delivers how the program ended.
func (p *Program) Done() <-chan error { return p.done }

// Close ends the program if it still runs.
func (p *Program) Close() {
	_ = windows.TerminateProcess(p.proc, 1)
	go windows.ClosePseudoConsole(p.con)
}
