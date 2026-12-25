//go:build !windows && !linux

package main

import (
	"context"
	"errors"
)

var errNotHere = errors.New("not on this system")

func launchApp(string) error { return errNotHere }

func runHidden(context.Context, string, ...string) error { return errNotHere }

func endOneKey(int) error { return errNotHere }

func askUser(string) bool { return false }

func windowsSession() string { return "" }

func updateTo() (dir, name string, ok bool) { return "", "", false }

func installTo() (string, bool) { return "", false }

func installCopy() (string, error) { return "", errNotHere }
