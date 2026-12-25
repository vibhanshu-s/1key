package main

// An agent needs 1Key while it is closed, for example after the computer was
// started, or after the file the user used to open was moved: `1key mcp` then
// opens the window. That gives the agent nothing: 1Key still asks for the
// passphrase, and for permission. If the user chose Quit, it stays closed until
// they open it, or sign in to Windows again.

import (
	"errors"
	"os"
	"path/filepath"
	"time"

	"1api.local/core/internal/onekey"
)

var (
	errOpened = errors.New("1Key was closed, so its window was opened just now. Tell the user to enter their passphrase there, then try again")
	errQuit   = errors.New("the user quit 1Key. Ask them to open the 1Key app and enter their passphrase, then try again")
)

// reopenPause keeps an agent that tries again and again from bringing the
// window back each time the user closes it.
const reopenPause = 5 * time.Minute

func quitNote() (string, error) {
	base, err := os.UserCacheDir()
	return filepath.Join(base, "1key", "quit-"+installTag()), err
}

// noteQuit remembers that the user chose Quit; forgetQuit, that they opened 1Key.
func noteQuit() {
	if f, err := quitNote(); err == nil && os.MkdirAll(filepath.Dir(f), 0o700) == nil {
		_ = os.WriteFile(f, []byte(windowsSession()), 0o600)
	}
}

func forgetQuit() {
	if f, err := quitNote(); err == nil {
		_ = os.Remove(f)
	}
}

func userQuit() bool {
	f, err := quitNote()
	if err != nil {
		return false
	}
	b, err := os.ReadFile(f)
	return err == nil && string(b) == windowsSession()
}

// openClosed is what an agent is told while 1Key is closed. m.mu is held.
func (m *mcpServer) openClosed() error {
	if !desktop || !m.mayOpen {
		return errClosed()
	}
	if userQuit() {
		return errQuit
	}
	if time.Since(m.opened) < reopenPause {
		return errClosed()
	}
	exe := selfPath()
	if dir, err := copyDir(); err == nil {
		if to, ok := onekey.NewerCopy(dir, updateKey()); ok {
			exe = to
		}
	}
	if err := launchApp(exe); err != nil {
		return errClosed()
	}
	m.opened = time.Now()
	return errOpened
}
