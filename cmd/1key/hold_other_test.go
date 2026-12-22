//go:build !windows

package main

import "testing"

func hold(*testing.T, string) func() { return func() {} }
