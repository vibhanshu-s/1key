package onekey

// Automatic locking: with nobody at the window and no agent using anything,
// the saved keys should not stay openable in memory.

import (
	"context"
	"database/sql"
	"sync"
	"sync/atomic"
	"time"

	"1api.local/core/internal/gateway"
	"1api.local/core/internal/logx"
)

type idleClock struct {
	last atomic.Int64 // wall clock, so time asleep counts
	busy atomic.Int64 // calls and sign-ins under way
	now  func() time.Time
}

func (c *idleClock) touch() {
	now := time.Now
	if c.now != nil {
		now = c.now
	}
	c.last.Store(now().UnixNano())
}

// begin marks something as under way until the returned func is called.
func (c *idleClock) begin() func() {
	c.busy.Add(1)
	var once sync.Once
	return func() { once.Do(func() { c.touch(); c.busy.Add(-1) }) }
}

type busySecret struct {
	gateway.SecretUse
	end func()
}

func (b busySecret) Release() { b.SecretUse.Release(); b.end() }

// while keeps 1Key open until the call that holds u is over, however long
// its answer streams.
func (c *idleClock) while(u gateway.SecretUse) gateway.SecretUse { return busySecret{u, c.begin()} }

// Touch records that the user or an agent just used 1Key.
func (s *Service) Touch() { s.idle.touch() }

// LockIfIdle locks 1Key when it was not used for limit; zero or less never
// locks. It reports whether it locked.
func (s *Service) LockIfIdle(ctx context.Context, limit time.Duration) bool {
	if limit <= 0 || s.idle.busy.Load() > 0 {
		return false
	}
	// Every use begins before or while the service lock is held for reading,
	// so with it held for writing nothing can start between check and lock.
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ukd == nil || s.idle.busy.Load() > 0 {
		return false
	}
	gone := s.now().UnixNano() - s.idle.last.Load()
	if gone < 0 { // the clock was set back: start counting again
		s.Touch()
		return false
	}
	if gone < int64(limit) {
		return false
	}
	details := map[string]any{"minutes": int(limit / time.Minute)}
	if err := s.st.WriteTx(ctx, func(tx *sql.Tx) error {
		return appendAuditTx(ctx, tx, s.ukd.app, s.now, "onekey.auto_locked", details)
	}); err != nil {
		s.log.Warn("onekey.auto_locked", logx.Any("details", details))
	}
	s.lockHeld()
	return true
}
