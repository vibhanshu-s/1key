package store

// Phase 1 close-out: W7 long-reader / checkpoint baseline observation
// and E1 W1b boundary invariant harness (store-level subset; no production
// behavior changed).
//
// W7 checkpoint policy tuning is NOT completed by this test: it
// measures the current default auto-checkpoint behavior and verifies that a
// long-lived read snapshot keeps WAL frames growing while an explicit
// TRUNCATE checkpoint after the reader closes truncates the WAL and preserves
// data. Choosing/changing a production checkpoint policy is DEFERRED.

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCheckpointLongReaderBaselineObservation(t *testing.T) {
	ctx := context.Background()
	path := pathForCheckpointTest(t)
	if err := Init(ctx, Config{Path: path, BusyTimeout: 2 * time.Second}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	s, err := Open(ctx, Config{Path: path, BusyTimeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() {
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()
	if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "CREATE TABLE w7(id INTEGER PRIMARY KEY, value TEXT NOT NULL)"); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO w7(id, value) VALUES (1, 'initial')")
		return err
	}); err != nil {
		t.Fatalf("init W7 table: %v", err)
	}

	// A second raw SQLite connection holds a long-lived read snapshot (the
	// production Store itself uses a single serialized connection; this
	// simulates a long reader for W7).
	readerDB, err := sql.Open("sqlite", buildDSN(path, time.Second))
	if err != nil {
		t.Fatalf("open raw reader: %v", err)
	}
	readerDB.SetMaxOpenConns(1)
	readerTx, err := readerDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		_ = readerDB.Close()
		t.Fatalf("begin reader tx: %v", err)
	}
	var count int
	if err := readerTx.QueryRowContext(ctx, "SELECT count(*) FROM w7").Scan(&count); err != nil {
		_ = readerTx.Rollback()
		_ = readerDB.Close()
		t.Fatalf("reader snapshot query: %v", err)
	}
	if count != 1 {
		t.Fatalf("reader initial count = %d, want 1", count)
	}

	before, err := os.Stat(path + "-wal")
	if err != nil {
		_ = readerTx.Rollback()
		_ = readerDB.Close()
		t.Fatalf("stat WAL before writes: %v", err)
	}
	payloadBase := strings.Repeat("A", 16*1024)
	for i := 0; i < 300; i++ {
		val := fmt.Sprintf("%s-%d", payloadBase, i)
		if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "UPDATE w7 SET value = ? WHERE id = 1", val)
			return err
		}); err != nil {
			_ = readerTx.Rollback()
			_ = readerDB.Close()
			t.Fatalf("write %d with long reader: %v", i, err)
		}
	}
	grown, err := os.Stat(path + "-wal")
	if err != nil {
		_ = readerTx.Rollback()
		_ = readerDB.Close()
		t.Fatalf("stat WAL after writes: %v", err)
	}
	if grown.Size() <= before.Size() || grown.Size() < 64*1024 {
		_ = readerTx.Rollback()
		_ = readerDB.Close()
		t.Fatalf("WAL did not grow under long reader: before=%d after=%d", before.Size(), grown.Size())
	}

	// The long reader must keep its snapshot value while the writer advances.
	var readerVal string
	if err := readerTx.QueryRowContext(ctx, "SELECT value FROM w7 WHERE id = 1").Scan(&readerVal); err != nil {
		_ = readerTx.Rollback()
		_ = readerDB.Close()
		t.Fatalf("reader snapshot re-read: %v", err)
	}
	if readerVal != "initial" {
		_ = readerTx.Rollback()
		_ = readerDB.Close()
		t.Fatalf("long reader snapshot value = %q, want %q", readerVal, "initial")
	}
	writerLen := queryInt(t, s, "SELECT length(value) FROM w7 WHERE id = 1")
	if writerLen <= len("initial") {
		t.Fatalf("writer did not observe updated value (length=%d)", writerLen)
	}

	if err := readerTx.Rollback(); err != nil {
		t.Fatalf("reader rollback: %v", err)
	}
	if err := readerDB.Close(); err != nil {
		t.Fatalf("close raw reader: %v", err)
	}

	// One more write, then an explicit TRUNCATE checkpoint must reduce WAL.
	if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "UPDATE w7 SET value = ? WHERE id = 1", payloadBase+"-final")
		return err
	}); err != nil {
		t.Fatalf("post-reader write: %v", err)
	}
	beforeCheckpoint, err := os.Stat(path + "-wal")
	if err != nil {
		t.Fatalf("stat WAL before checkpoint: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		t.Fatalf("PRAGMA wal_checkpoint(TRUNCATE): %v", err)
	}
	afterCheckpoint, err := os.Stat(path + "-wal")
	if err != nil {
		t.Fatalf("stat WAL after checkpoint: %v", err)
	}
	t.Logf("T044 W7 baseline: wal before=%d grown=%d beforeCheckpoint=%d afterTruncate=%d", before.Size(), grown.Size(), beforeCheckpoint.Size(), afterCheckpoint.Size())
	if afterCheckpoint.Size() >= grown.Size()/2 {
		t.Fatalf("explicit TRUNCATE checkpoint did not shrink WAL: grown=%d after=%d", grown.Size(), afterCheckpoint.Size())
	}
	if got := queryString(t, s, "PRAGMA integrity_check"); got != "ok" {
		t.Fatalf("integrity_check after checkpoint = %q, want ok", got)
	}
	if got := queryInt(t, s, "SELECT count(*) FROM w7"); got != 1 {
		t.Fatalf("W7 row count after checkpoint = %d, want 1", got)
	}
}

func pathForCheckpointTest(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "w7.db")
}

// TestADR005E1W1bBoundaryInvariantObserverStoreHarness exercises the store
// layer with a CHECK-constrained budget ledger: 1000 concurrent reservation
// attempts against budget B=1000 with estimate=100 must accept exactly 10 and
// deny 990 with zero overshoot. This is a store-level harness only: the
// production policy/quota engine and AC-POL-04 100/100 runs belong to Phase 3
// and remain DEFERRED.
func TestADR005E1W1bBoundaryInvariantObserverStoreHarness(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "w1b.db")
	if err := Init(ctx, Config{Path: path, BusyTimeout: 5 * time.Second}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	s, err := Open(ctx, Config{Path: path, BusyTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() {
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()
	const (
		budget   = 1000
		estimate = 100
		attempts = 1000
		workers  = 20
	)
	if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "CREATE TABLE quota_harness(id INTEGER PRIMARY KEY CHECK(id = 1), limit_units INTEGER NOT NULL, reserved INTEGER NOT NULL CHECK(reserved >= 0 AND reserved <= limit_units))"); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO quota_harness(id, limit_units, reserved) VALUES (1, ?, 0)", budget)
		return err
	}); err != nil {
		t.Fatalf("init quota harness: %v", err)
	}

	var accepted, denied int64
	var wg sync.WaitGroup
	errCh := make(chan error, attempts)
	perWorker := attempts / workers
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				ok := false
				err := s.WriteTx(ctx, func(tx *sql.Tx) error {
					res, err := tx.ExecContext(ctx, "UPDATE quota_harness SET reserved = reserved + ? WHERE id = 1 AND reserved + ? <= limit_units", estimate, estimate)
					if err != nil {
						return err
					}
					n, err := res.RowsAffected()
					if err != nil {
						return err
					}
					if n == 1 {
						ok = true
					} else if n != 0 {
						return fmt.Errorf("unexpected rows affected: %d", n)
					}
					return nil
				})
				if err != nil {
					errCh <- err
					return
				}
				if ok {
					atomic.AddInt64(&accepted, 1)
				} else {
					atomic.AddInt64(&denied, 1)
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Errorf("WriteTx error in W1b harness: %v", err)
	}

	if got := atomic.LoadInt64(&accepted); got != 10 {
		t.Errorf("accepted reservations = %d, want exactly 10 (floor(1000/100))", got)
	}
	if got := atomic.LoadInt64(&denied); got != attempts-10 {
		t.Errorf("denied reservations = %d, want %d", got, attempts-10)
	}
	reserved := queryInt(t, s, "SELECT reserved FROM quota_harness WHERE id = 1")
	limit := queryInt(t, s, "SELECT limit_units FROM quota_harness WHERE id = 1")
	if reserved != budget || limit != budget {
		t.Errorf("post-state reserved=%d limit=%d, want %d/%d (invariant reserved <= limit_units)", reserved, limit, budget, budget)
	}
	if reserved > limit {
		t.Fatalf("overshoot observed: reserved=%d > limit=%d", reserved, limit)
	}

	// Schema CHECK constraint is defense in depth: a direct over-limit update
	// fails closed and leaves state unchanged.
	directErr := s.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "UPDATE quota_harness SET reserved = reserved + 1 WHERE id = 1")
		return err
	})
	if directErr == nil {
		t.Fatal("over-limit direct UPDATE succeeded despite CHECK constraint")
	}
	if got := queryInt(t, s, "SELECT reserved FROM quota_harness WHERE id = 1"); got != budget {
		t.Fatalf("reserved after refused over-limit update = %d, want %d", got, budget)
	}
}
