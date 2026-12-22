//go:build !windows

package frame

import "errors"

// Start: only Windows has the frame; elsewhere the browser's own window is used.
func Start(string, func(string)) (*Frame, error) { return nil, errors.New("no frame here") }

// Main is never reached.
func Main([]string) error { return errors.New("no frame here") }
