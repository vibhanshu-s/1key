//go:build !windows

package browser

// Shield has no implementation here (docs/SECURITY.md).
func (b *Browser) Shield() error { return nil }

// Children is only needed by tests on Windows.
func Children(int) ([]int, error) { return nil, nil }
