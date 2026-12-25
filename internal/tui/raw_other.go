//go:build !linux && !windows

package tui

import "os"

func makeRaw(_, _ *os.File) (func(), error) { return nil, ErrNoTerminal }

func sizeOf(*os.File) (int, int) { return 80, 24 }
