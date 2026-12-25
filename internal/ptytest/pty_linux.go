package ptytest

import (
	"io"
	"os"
	"os/exec"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// Program runs in a terminal of its own.
type Program struct {
	*Screen
	Keys io.Writer // what the person types
	pty  *os.File
	cmd  *exec.Cmd
	done chan error
}

// Start runs exe with args in a new terminal.
func Start(cols, rows int, env []string, exe string, args ...string) (*Program, error) {
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	n, err := unix.IoctlGetInt(int(m.Fd()), unix.TIOCGPTN)
	if err == nil {
		err = unix.IoctlSetPointerInt(int(m.Fd()), unix.TIOCSPTLCK, 0)
	}
	if err == nil {
		err = unix.IoctlSetWinsize(int(m.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: uint16(rows), Col: uint16(cols)})
	}
	if err != nil {
		m.Close()
		return nil, err
	}
	t, err := os.OpenFile("/dev/pts/"+strconv.Itoa(n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		m.Close()
		return nil, err
	}
	defer t.Close()
	p := &Program{Screen: NewScreen(cols, rows), Keys: m, pty: m, cmd: exec.Command(exe, args...), done: make(chan error, 1)}
	p.cmd.Env, p.cmd.Stdin, p.cmd.Stdout, p.cmd.Stderr = env, t, t, t
	p.cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := p.cmd.Start(); err != nil {
		m.Close()
		return nil, err
	}
	go func() { _, _ = io.Copy(p.Screen, m) }()
	go func() { p.done <- p.cmd.Wait() }()
	return p, nil
}

// Done delivers how the program ended.
func (p *Program) Done() <-chan error { return p.done }

// Close ends the program if it still runs.
func (p *Program) Close() { _ = p.cmd.Process.Kill(); _ = p.pty.Close() }
