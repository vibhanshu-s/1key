package store

// Phase 1 close-out: store-level WAL-aware snapshot/restore foundation
// harness for AC-OPS-01 / ADR005-E5 (subset only).
//
// This is NOT the ADR005-E5 encrypted backup archive: backup creation under a
// recovery-derived backup KEK that re-wraps vault DEKs independently of the
// primary KEK (and restore re-wrapping under a new primary KEK) requires the
// Phase 2 vault and is DEFERRED to Phase 2. What is tested here is only that a
// consistent SQLite snapshot can be taken from an open WAL-mode Store,
// restored into a fresh Store on the same host with baseline config verified,
// and that a tampered snapshot fails closed.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWALSnapshotRestoreFoundationRoundTrip(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	origPath := filepath.Join(dir, "original.db")
	if err := Init(ctx, Config{Path: origPath, BusyTimeout: time.Second}); err != nil {
		t.Fatalf("Init original: %v", err)
	}
	s, err := Open(ctx, Config{Path: origPath, BusyTimeout: time.Second})
	if err != nil {
		t.Fatalf("Open original: %v", err)
	}
	if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "CREATE TABLE snapshot_ledger(id INTEGER PRIMARY KEY, value TEXT NOT NULL)"); err != nil {
			return err
		}
		for i := 1; i <= 5; i++ {
			if _, err := tx.ExecContext(ctx, "INSERT INTO snapshot_ledger(id, value) VALUES (?, ?)", i, fmt.Sprintf("snapshot-row-%d", i)); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, "PRAGMA user_version = 7")
		return err
	}); err != nil {
		t.Fatalf("seed original: %v", err)
	}
	if _, err := os.Stat(origPath + "-wal"); err != nil {
		t.Fatalf("expected active WAL before online snapshot: %v", err)
	}

	// Online snapshot while the Store is open (WAL-aware SQLite snapshot into a
	// standalone file).
	snapPath := filepath.Join(dir, "snapshot.db")
	stmt := fmt.Sprintf("VACUUM INTO '%s'", strings.ReplaceAll(filepath.ToSlash(snapPath), "'", "''"))
	if _, err := s.db.ExecContext(ctx, stmt); err != nil {
		t.Fatalf("VACUUM INTO snapshot: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close original: %v", err)
	}

	// Restore/verify the snapshot in a fresh Store (fresh path, same host).
	restored, err := Open(ctx, Config{Path: snapPath, BusyTimeout: time.Second})
	if err != nil {
		t.Fatalf("Open restored snapshot: %v", err)
	}
	assertBaselineAfterReopen(t, restored)
	if got := queryInt(t, restored, "PRAGMA user_version"); got != 7 {
		t.Errorf("restored user_version = %d, want 7", got)
	}
	if got := queryInt(t, restored, "SELECT count(*) FROM snapshot_ledger"); got != 5 {
		t.Errorf("restored row count = %d, want 5", got)
	}
	for i := 1; i <= 5; i++ {
		if got, want := queryString(t, restored, "SELECT value FROM snapshot_ledger WHERE id = ?", i), fmt.Sprintf("snapshot-row-%d", i); got != want {
			t.Errorf("restored row %d = %q, want %q", i, got, want)
		}
	}
	if err := restored.Close(); err != nil {
		t.Fatalf("Close restored: %v", err)
	}

	// Tampered snapshot must be rejected fail-closed at Open.
	data, err := os.ReadFile(snapPath)
	if err != nil {
		t.Fatalf("read snapshot: %v", err)
	}
	copy(data, []byte("TAMPERED-SNAPSHOT-NOT-SQLITE-HEADER"))
	tamperedPath := filepath.Join(dir, "tampered-snapshot.db")
	if err := os.WriteFile(tamperedPath, data, 0o600); err != nil {
		t.Fatalf("write tampered snapshot: %v", err)
	}
	ts, err := Open(ctx, Config{Path: tamperedPath, BusyTimeout: 200 * time.Millisecond})
	if err == nil {
		_ = ts.Close()
		t.Fatal("Open succeeded on tampered snapshot, want fail-closed ErrStoreCorrupt")
	}
	if !errors.Is(err, ErrStoreCorrupt) {
		t.Fatalf("Open tampered snapshot error = %v, want ErrStoreCorrupt", err)
	}
}
