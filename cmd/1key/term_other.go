//go:build !windows && !linux && !darwin

package main

import "os"

func isTerminal(*os.File) bool { return false }

func withEchoOff(_ *os.File, fn func() error) error { return fn() }
