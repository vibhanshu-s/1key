//go:build !windows && !linux

package ptytest

import (
	"errors"
	"io"
)

// Program runs in a terminal of its own.
type Program struct {
	*Screen
	Keys io.Writer
}

// Start is not available on this system.
func Start(int, int, []string, string, ...string) (*Program, error) {
	return nil, errors.New("not on this system")
}

// Done never delivers anything here.
func (p *Program) Done() <-chan error { return nil }

// Close does nothing here.
func (p *Program) Close() {}
