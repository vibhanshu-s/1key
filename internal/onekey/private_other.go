//go:build !linux

package onekey

import (
	"context"
	"errors"
	"net"
)

// ListenPrivate: only Linux needs a socket of its own (private_linux.go).
// Elsewhere the system says who is at the other end of a TCP connection.
func ListenPrivate(string) (net.Listener, string, error) { return nil, "", nil }

func dialPrivate(context.Context, string) (net.Conn, error) {
	return nil, errors.New("not on this system")
}
