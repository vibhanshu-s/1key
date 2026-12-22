package store

// Phase 1 close-out: ADR005-E1 benchmark harness subset (W1/W1b/W2/W3/W4/
// W5 mapped store-level workloads) for AC-OPS-01 / PT-OPS-01.
//
// Honest scope: these are test-only Go benchmarks over the existing production
// Store configuration (modernc.org/sqlite v1.64.0, WAL, synchronous=FULL,
// single writer MaxOpenConns(1)). They are NOT the full ADR005-E1 benchmark
// matrix: no cgo SQLite reference (S2), no bbolt fallback (B1), no dedicated
// reader-pool variant, no streaming/lease engine, no atomic
// quota policy engine, and no upstream-call fail-closed matrix. W5 NORMAL is informational only and never a production path
// (production Store enforces synchronous=FULL). Do not use these numbers as
// ADR-005 acceptance evidence; ADR-005 remains Proposed/conditional and full
// E1 gates remain DEFERRED/NOT RUN.

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func openBenchStore(b *testing.B, setup func(ctx context.Context, s *Store) error) (*Store, context.Context) {
	b.Helper()
	ctx := context.Background()
	cfg := Config{Path: filepath.Join(b.TempDir(), "bench.db"), BusyTimeout: 5 * time.Second}
	if err := Init(ctx, cfg); err != nil {
		b.Fatalf("Init bench store: %v", err)
	}
	s, err := Open(ctx, cfg)
	if err != nil {
		b.Fatalf("Open bench store: %v", err)
	}
	if setup != nil {
		if err := setup(ctx, s); err != nil {
			_ = s.Close()
			b.Fatalf("bench setup: %v", err)
		}
	}
	b.ResetTimer()
	return s, ctx
}

// BenchmarkADR005E1W1ReserveBoundary measures sequential atomic reserve
// transactions against a CHECK-constrained budget ledger (commit per op,
// synchronous=FULL). It is a mapped store-level subset of W1/W1b; concurrent
// 100/100 boundary runs and the production quota engine are DEFERRED (store-level concurrency harness is in checkpoint_test.go).
func BenchmarkADR005E1W1ReserveBoundary(b *testing.B) {
	const estimate = 100
	limit := int64(b.N)*estimate + estimate
	s, ctx := openBenchStore(b, func(ctx context.Context, s *Store) error {
		return s.WriteTx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, "CREATE TABLE quota(id INTEGER PRIMARY KEY CHECK(id = 1), limit_units INTEGER NOT NULL, reserved INTEGER NOT NULL CHECK(reserved >= 0 AND reserved <= limit_units))"); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, "INSERT INTO quota(id, limit_units, reserved) VALUES (1, ?, 0)", limit)
			return err
		})
	})
	defer func() { _ = s.Close() }()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		err := s.WriteTx(ctx, func(tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, "UPDATE quota SET reserved = reserved + ? WHERE id = 1 AND reserved + ? <= limit_units", estimate, estimate)
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err != nil || n != 1 {
				return fmt.Errorf("reserve rows affected=%d err=%v", n, err)
			}
			return nil
		})
		if err != nil {
			b.Fatalf("reserve tx: %v", err)
		}
	}
}

// BenchmarkADR005E1W1bBoundaryDeny measures the denied reservation path when
// the budget is already exhausted (0 rows affected, no counter write).
func BenchmarkADR005E1W1bBoundaryDeny(b *testing.B) {
	const estimate = 100
	s, ctx := openBenchStore(b, func(ctx context.Context, s *Store) error {
		return s.WriteTx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, "CREATE TABLE quota(id INTEGER PRIMARY KEY CHECK(id = 1), limit_units INTEGER NOT NULL, reserved INTEGER NOT NULL CHECK(reserved >= 0 AND reserved <= limit_units))"); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, "INSERT INTO quota(id, limit_units, reserved) VALUES (1, 0, 0)")
			return err
		})
	})
	defer func() { _ = s.Close() }()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		err := s.WriteTx(ctx, func(tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, "UPDATE quota SET reserved = reserved + ? WHERE id = 1 AND reserved + ? <= limit_units", estimate, estimate)
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err != nil || n != 0 {
				return fmt.Errorf("deny rows affected=%d err=%v", n, err)
			}
			return nil
		})
		if err != nil {
			b.Fatalf("deny tx: %v", err)
		}
	}
}

// BenchmarkADR005E1W2HotKey measures serialized hot-key updates (one hot row)
// with one synchronous=FULL commit per operation.
func BenchmarkADR005E1W2HotKey(b *testing.B) {
	s, ctx := openBenchStore(b, func(ctx context.Context, s *Store) error {
		return s.WriteTx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, "CREATE TABLE hot(id INTEGER PRIMARY KEY, n INTEGER NOT NULL)"); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, "INSERT INTO hot(id, n) VALUES (1, 0)")
			return err
		})
	})
	defer func() { _ = s.Close() }()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "UPDATE hot SET n = n + 1 WHERE id = 1")
			return err
		}); err != nil {
			b.Fatalf("hot key tx: %v", err)
		}
	}
}

// BenchmarkADR005E1W3MixedKeys measures mixed/skewed-key updates (deterministic
// skew, no randomness) with one synchronous=FULL commit per operation.
func BenchmarkADR005E1W3MixedKeys(b *testing.B) {
	const keys = 64
	s, ctx := openBenchStore(b, func(ctx context.Context, s *Store) error {
		return s.WriteTx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, "CREATE TABLE mixed(id INTEGER PRIMARY KEY, n INTEGER NOT NULL)"); err != nil {
				return err
			}
			for id := 1; id <= keys; id++ {
				if _, err := tx.ExecContext(ctx, "INSERT INTO mixed(id, n) VALUES (?, 0)", id); err != nil {
					return err
				}
			}
			return nil
		})
	})
	defer func() { _ = s.Close() }()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var key int
		switch i % 8 {
		case 0, 1, 2, 3:
			key = 1
		case 4, 5:
			key = 2 + i%3
		default:
			key = 5 + (i*7)%(keys-4)
		}
		if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "UPDATE mixed SET n = n + 1 WHERE id = ?", key)
			return err
		}); err != nil {
			b.Fatalf("mixed key tx: %v", err)
		}
	}
}

// BenchmarkADR005E1W4ReserveSettle measures a store-level reserve-then-settle
// pair (two synchronous=FULL commits per operation) without any streaming or
// lease engine (mapped subset only).
func BenchmarkADR005E1W4ReserveSettle(b *testing.B) {
	s, ctx := openBenchStore(b, func(ctx context.Context, s *Store) error {
		return s.WriteTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "CREATE TABLE reservations(id INTEGER PRIMARY KEY, state TEXT NOT NULL, amount INTEGER NOT NULL)")
			return err
		})
	})
	defer func() { _ = s.Close() }()

	id := 0
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		id++
		resID := id
		if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "INSERT INTO reservations(id, state, amount) VALUES (?, 'reserved', 100)", resID)
			return err
		}); err != nil {
			b.Fatalf("reserve insert: %v", err)
		}
		if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "UPDATE reservations SET state = 'settled' WHERE id = ?", resID)
			return err
		}); err != nil {
			b.Fatalf("settle update: %v", err)
		}
	}
}

// BenchmarkADR005E1W5CommitFULL measures committed writes with a 1 KiB payload
// on the production Store configuration (WAL + synchronous=FULL).
func BenchmarkADR005E1W5CommitFULL(b *testing.B) {
	s, ctx := openBenchStore(b, func(ctx context.Context, s *Store) error {
		return s.WriteTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "CREATE TABLE durable(id INTEGER PRIMARY KEY, payload TEXT NOT NULL)")
			return err
		})
	})
	defer func() { _ = s.Close() }()

	payload := strings.Repeat("D", 1024)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		id := i + 1
		if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "INSERT INTO durable(id, payload) VALUES (?, ?)", id, payload)
			return err
		}); err != nil {
			b.Fatalf("durable commit tx: %v", err)
		}
	}
}

// benchRawSynchronousDSN intentionally mirrors the store production DSN builder
// (buildDSN in store.go), except that it takes an explicit synchronous mode so
// the informational NORMAL benchmark can measure the durability trade-off.
// Production buildDSN/Store.Open always enforce journal_mode=WAL and
// synchronous=FULL; this helper is test-only and must not be used by product
// code. Keep the pragma/_txlock set in sync with buildDSN if it changes.
func benchRawSynchronousDSN(path, syncMode string, busyTimeout time.Duration) string {
	slashPath := filepath.ToSlash(path)
	if !strings.HasPrefix(slashPath, "/") {
		slashPath = "/" + slashPath
	}
	u := &url.URL{Scheme: "file", Path: slashPath}
	q := url.Values{}
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "synchronous("+syncMode+")")
	q.Add("_pragma", fmt.Sprintf("busy_timeout(%d)", busyTimeout.Milliseconds()))
	q.Add("_txlock", "immediate")
	u.RawQuery = q.Encode()
	return u.String()
}

// BenchmarkADR005E1W5CommitNORMALInformational is an informational benchmark
// only: it uses a raw driver connection with synchronous=NORMAL to report the
// durability/throughput trade-off mentioned in ADR-005. It is NOT a production
// path: the Store always enforces synchronous=FULL.
func BenchmarkADR005E1W5CommitNORMALInformational(b *testing.B) {
	ctx := context.Background()
	path := filepath.Join(b.TempDir(), "bench-normal.db")
	db, err := sql.Open("sqlite", benchRawSynchronousDSN(path, "NORMAL", 5*time.Second))
	if err != nil {
		b.Fatalf("open raw NORMAL connection: %v", err)
	}
	db.SetMaxOpenConns(1)
	defer func() { _ = db.Close() }()
	if _, err := db.ExecContext(ctx, "CREATE TABLE durable(id INTEGER PRIMARY KEY, payload TEXT NOT NULL)"); err != nil {
		b.Fatalf("raw NORMAL schema: %v", err)
	}
	var journal string
	if err := db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journal); err != nil || !strings.EqualFold(journal, "wal") {
		b.Fatalf("raw NORMAL journal_mode=%q err=%v", journal, err)
	}
	var syncMode int
	if err := db.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&syncMode); err != nil || syncMode != 1 {
		b.Fatalf("raw NORMAL synchronous=%d err=%v, want 1 (NORMAL informational)", syncMode, err)
	}

	payload := strings.Repeat("D", 1024)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		id := i + 1
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			b.Fatalf("raw NORMAL begin: %v", err)
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO durable(id, payload) VALUES (?, ?)", id, payload); err != nil {
			_ = tx.Rollback()
			b.Fatalf("raw NORMAL insert: %v", err)
		}
		if err := tx.Commit(); err != nil {
			b.Fatalf("raw NORMAL commit: %v", err)
		}
	}
}
