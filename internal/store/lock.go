package store

import "sync"

// processLock is an exclusive OS-level lock held for the lifetime of an open
// Store so a second store instance/process fails closed instead of sharing
// the embedded database.
type processLock struct {
	mu      sync.Mutex
	release func() error
}

func (l *processLock) close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.release == nil {
		return nil
	}
	if err := l.release(); err != nil {
		// Retain the release function so a later attempt can retry and report
		// the failure; the lock is not silently considered released.
		return err
	}
	l.release = nil
	return nil
}
