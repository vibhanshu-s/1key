//go:build !windows

package main

func hideConsole()                    {}
func showProblem(string)              {}
func prepareBrowserProtection() error { return nil }

func letForward() {}
