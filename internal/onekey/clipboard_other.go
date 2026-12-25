//go:build !windows

package onekey

import (
	"errors"
	"time"
)

// CopyPrivately and ClipboardHolds are for the window, which only Windows has.
func CopyPrivately(string, time.Duration) error { return errors.New("not on this system") }

// ClipboardHolds: see CopyPrivately.
func ClipboardHolds(string, bool) (bool, error) { return false, nil }
