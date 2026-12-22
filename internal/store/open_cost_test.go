package store

// follow-up: informational benchmark for quick_check-at-Open cost.
// This is an observation baseline only (no pass/fail threshold).

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func BenchmarkT046OpenQuickCheckBaseline(b *testing.B) {
	ctx := context.Background()
	dir := b.TempDir()
	path := filepath.Join(dir, "open-check.db")
	cfg := Config{Path: path, BusyTimeout: time.Second}
	if err := Init(ctx, cfg); err != nil {
		b.Fatalf("Init: %v", err)
	}
	s, err := Open(ctx, cfg)
	if err != nil {
		b.Fatalf("Open seed: %v", err)
	}
	payload := strings.Repeat("q", 512)
	if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "CREATE TABLE open_check(id INTEGER PRIMARY KEY, value TEXT NOT NULL)"); err != nil {
			return err
		}
		for i := 1; i <= 200; i++ {
			if _, err := tx.ExecContext(ctx, "INSERT INTO open_check(id, value) VALUES (?, ?)", i, fmt.Sprintf("%d-%s", i, payload)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		_ = s.Close()
		b.Fatalf("seed write: %v", err)
	}
	if err := s.Close(); err != nil {
		b.Fatalf("seed Close: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s, err := Open(ctx, cfg)
		if err != nil {
			b.Fatalf("Open: %v", err)
		}
		if err := s.Close(); err != nil {
			b.Fatalf("Close: %v", err)
		}
	}
}
