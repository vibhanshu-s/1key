//go:build windows

package tui

import (
	"os"

	"golang.org/x/sys/windows"
)

// 1Key for Windows has a window. This is here so that the menu of 1Key for
// Linux can be tried and tested on Windows too.

func makeRaw(in, out *os.File) (func(), error) {
	i, o := windows.Handle(in.Fd()), windows.Handle(out.Fd())
	var im, om uint32
	if err := windows.GetConsoleMode(i, &im); err != nil {
		return nil, err
	}
	if err := windows.GetConsoleMode(o, &om); err != nil {
		return nil, err
	}
	raw := im&^(windows.ENABLE_ECHO_INPUT|windows.ENABLE_LINE_INPUT|windows.ENABLE_PROCESSED_INPUT) | windows.ENABLE_VIRTUAL_TERMINAL_INPUT
	if err := windows.SetConsoleMode(i, raw); err != nil {
		return nil, err
	}
	if err := windows.SetConsoleMode(o, om|windows.ENABLE_PROCESSED_OUTPUT|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING); err != nil {
		_ = windows.SetConsoleMode(i, im)
		return nil, err
	}
	return func() { _ = windows.SetConsoleMode(i, im); _ = windows.SetConsoleMode(o, om) }, nil
}

func sizeOf(out *os.File) (int, int) {
	var b windows.ConsoleScreenBufferInfo
	if windows.GetConsoleScreenBufferInfo(windows.Handle(out.Fd()), &b) != nil {
		return 80, 24
	}
	return int(b.Window.Right-b.Window.Left) + 1, int(b.Window.Bottom-b.Window.Top) + 1
}
