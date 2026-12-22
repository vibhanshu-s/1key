package store

// fault-injection tests for R-02 store fail-closed behavior:
// Open must refuse missing, zero-length, truncated or corrupt datastores and
// corrupt/truncated WAL files; Open must never implicitly create a datastore;
// and deleted/missing datastores must fail closed while other 1Key state
// (audit anchors/history/roster, key material under <data-dir>/keys) exists.
// Open must not create or modify files on a refused open.
//
//
// This file was added tests-first: the first commit asserted the
// required fail-closed behavior before the implementation fix and captured the
// pre-fix failures; the setup helpers were then updated to explicit Init and
// the fix implemented in the following commits.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func faultTestConfig(path string) Config {
	return Config{Path: path, BusyTimeout: 200 * time.Millisecond}
}

// faultSeedClosedDatabase creates a valid WAL-mode database with a table and
// rows, then closes it so the main database file is consistent and has no WAL.
func faultSeedClosedDatabase(t *testing.T, dir, name string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	cfg := Config{Path: path, BusyTimeout: time.Second}
	if err := Init(context.Background(), cfg); err != nil {
		t.Fatalf("seed Init(%s): %v", name, err)
	}
	s, err := Open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("seed Open(%s): %v", name, err)
	}
	if err := s.WriteTx(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(context.Background(), "CREATE TABLE fault_ledger(id INTEGER PRIMARY KEY, value TEXT NOT NULL)"); err != nil {
			return err
		}
		for i := 1; i <= 20; i++ {
			if _, err := tx.ExecContext(context.Background(), "INSERT INTO fault_ledger(id, value) VALUES (?, ?)", i, strings.Repeat(fmt.Sprintf("row-%02d-", i), 60)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		_ = s.Close()
		t.Fatalf("seed write: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("seed Close: %v", err)
	}
	if _, err := os.Stat(path + "-wal"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no WAL after clean seed close (err=%v)", err)
	}
	return path
}

// faultSeedWALSnapshot creates a valid open database with uncheckpointed WAL
// frames, copies db+wal into snapshotDir before close, and returns the copied
// db path, copied wal path, and the original main db page size.
func faultSeedWALSnapshot(t *testing.T, sourceDir, snapshotDir string) (dbPath, walPath string, pageSize int) {
	t.Helper()
	srcPath := filepath.Join(sourceDir, "source.db")
	srcCfg := Config{Path: srcPath, BusyTimeout: time.Second}
	if err := Init(context.Background(), srcCfg); err != nil {
		t.Fatalf("seed WAL Init: %v", err)
	}
	s, err := Open(context.Background(), srcCfg)
	if err != nil {
		t.Fatalf("seed WAL Open: %v", err)
	}
	if err := s.WriteTx(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(context.Background(), "CREATE TABLE fault_wal(id INTEGER PRIMARY KEY, value TEXT NOT NULL)"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(context.Background(), "INSERT INTO fault_wal(id, value) VALUES (1, 'one')"); err != nil {
			return err
		}
		return nil
	}); err != nil {
		_ = s.Close()
		t.Fatalf("seed WAL write: %v", err)
	}
	if err := os.MkdirAll(snapshotDir, 0o700); err != nil {
		_ = s.Close()
		t.Fatalf("mkdir snapshot: %v", err)
	}
	for _, suffix := range []string{"", "-wal"} {
		data, err := os.ReadFile(srcPath + suffix)
		if err != nil {
			_ = s.Close()
			t.Fatalf("read source%s: %v", suffix, err)
		}
		if suffix == "-wal" && len(data) == 0 {
			_ = s.Close()
			t.Fatal("source WAL snapshot is empty; fault test needs WAL frames")
		}
		if err := os.WriteFile(filepath.Join(snapshotDir, "source.db"+suffix), data, 0o600); err != nil {
			_ = s.Close()
			t.Fatalf("write snapshot%s: %v", suffix, err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatalf("seed WAL Close: %v", err)
	}
	dbPath = filepath.Join(snapshotDir, "source.db")
	walPath = dbPath + "-wal"
	header, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("read snapshot db: %v", err)
	}
	pageSize = int(header[16])<<8 | int(header[17])
	if pageSize == 1 {
		pageSize = 65536
	}
	if pageSize < 512 || pageSize > 65536 {
		t.Fatalf("unexpected page size %d", pageSize)
	}
	return dbPath, walPath, pageSize
}

// faultDirSnapshot captures relative file paths and content hashes, plus
// directory names, for no-modification assertions.
func faultDirSnapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := make(map[string]string)
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		if d.IsDir() {
			out[rel+string(filepath.Separator)] = "dir"
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		info, err := d.Info()
		if err != nil {
			return err
		}
		out[rel] = fmt.Sprintf("file:%x:%d", sum, info.Size())
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot dir %s: %v", dir, err)
	}
	return out
}

func faultAssertNoChanges(t *testing.T, before, after map[string]string) {
	t.Helper()
	for k, v := range before {
		if after[k] != v {
			t.Errorf("refused Open modified %s: before=%q after=%q", k, v, after[k])
		}
	}
	for k, v := range after {
		if _, ok := before[k]; !ok {
			t.Errorf("refused Open created new entry %s (%s)", k, v)
		}
	}
}

func TestStoreOpenMissingDatabaseFailsClosedNotInitialized(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "1api.db")
	before := faultDirSnapshot(t, dir)

	s, err := Open(context.Background(), faultTestConfig(path))
	if err == nil {
		_ = s.Close()
		t.Fatal("Open succeeded on missing database; must fail closed and never create a new DB implicitly")
	}
	if !errors.Is(err, ErrStoreNotInitialized) {
		t.Fatalf("Open missing database error = %v, want ErrStoreNotInitialized", err)
	}
	if !strings.Contains(strings.ToLower(err.Error()), "not initialized") {
		t.Fatalf("Open missing database error = %v, want clear not-initialized error", err)
	}
	after := faultDirSnapshot(t, dir)
	faultAssertNoChanges(t, before, after)
}

func TestStoreOpenZeroLengthDatabaseFailsClosed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "1api.db")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatalf("write zero-length db: %v", err)
	}
	before := faultDirSnapshot(t, dir)

	s, err := Open(context.Background(), faultTestConfig(path))
	if err == nil {
		_ = s.Close()
		t.Fatal("Open succeeded on zero-length database; must fail closed")
	}
	if !errors.Is(err, ErrStoreCorrupt) {
		t.Fatalf("Open zero-length database error = %v, want ErrStoreCorrupt", err)
	}
	if !strings.Contains(strings.ToLower(err.Error()), "zero-length") {
		t.Fatalf("Open zero-length error = %v, want clear zero-length detail", err)
	}
	after := faultDirSnapshot(t, dir)
	faultAssertNoChanges(t, before, after)
}

func TestStoreOpenTruncatedDatabaseVariousLengthsFailsClosed(t *testing.T) {
	dir := t.TempDir()
	validPath := faultSeedClosedDatabase(t, dir, "valid.db")
	valid, err := os.ReadFile(validPath)
	if err != nil {
		t.Fatalf("read valid db: %v", err)
	}
	pageSize := int(valid[16])<<8 | int(valid[17])
	if pageSize == 1 {
		pageSize = 65536
	}
	if len(valid) < 2*pageSize {
		t.Fatalf("seed database has %d bytes (<2 pages %d); need multi-page fixture", len(valid), pageSize)
	}
	lengths := []int{1, 16, 99, 100, 511, 512, pageSize - 1, pageSize, len(valid) / 3, len(valid) / 2, len(valid) - pageSize, len(valid) - 1}
	seen := map[int]bool{}
	for _, n := range lengths {
		if n <= 0 || n >= len(valid) || seen[n] {
			continue
		}
		seen[n] = true
		t.Run(fmt.Sprintf("length-%d", n), func(t *testing.T) {
			sub := t.TempDir()
			p := filepath.Join(sub, "1api.db")
			if err := os.WriteFile(p, valid[:n], 0o600); err != nil {
				t.Fatalf("write truncated db: %v", err)
			}
			before := faultDirSnapshot(t, sub)
			s, err := Open(context.Background(), faultTestConfig(p))
			if err == nil {
				_ = s.Close()
				t.Fatalf("Open succeeded on database truncated to %d/%d bytes; must fail closed", n, len(valid))
			}
			if !errors.Is(err, ErrStoreCorrupt) {
				t.Fatalf("Open truncated (%d bytes) error = %v, want ErrStoreCorrupt", n, err)
			}
			after := faultDirSnapshot(t, sub)
			faultAssertNoChanges(t, before, after)
		})
	}
}

func TestStoreOpenCorruptHeaderAndInteriorDataFailsClosed(t *testing.T) {
	dir := t.TempDir()
	validPath := faultSeedClosedDatabase(t, dir, "valid.db")
	valid, err := os.ReadFile(validPath)
	if err != nil {
		t.Fatalf("read valid db: %v", err)
	}
	pageSize := int(valid[16])<<8 | int(valid[17])
	if pageSize == 1 {
		pageSize = 65536
	}
	if len(valid) < 2*pageSize {
		t.Fatalf("seed database has %d bytes (<2 pages %d)", len(valid), pageSize)
	}

	cases := []struct {
		name  string
		build func([]byte) []byte
	}{
		{
			name: "corrupt header magic",
			build: func(b []byte) []byte {
				out := append([]byte(nil), b...)
				copy(out, []byte("NOT-A-SQLITE-DATABASE-HEADER"))
				return out
			},
		},
		{
			name: "corrupt page 2 b-tree header",
			build: func(b []byte) []byte {
				out := append([]byte(nil), b...)
				out[pageSize] = 0 // invalid b-tree page type (valid 0x0d/0x0a/0x05/0x02)
				return out
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sub := t.TempDir()
			p := filepath.Join(sub, "1api.db")
			if err := os.WriteFile(p, tc.build(valid), 0o600); err != nil {
				t.Fatalf("write corrupt db: %v", err)
			}
			before := faultDirSnapshot(t, sub)
			s, err := Open(context.Background(), faultTestConfig(p))
			if err == nil {
				_ = s.Close()
				t.Fatalf("Open succeeded on %s; must fail closed", tc.name)
			}
			if !errors.Is(err, ErrStoreCorrupt) {
				t.Fatalf("Open %s error = %v, want ErrStoreCorrupt", tc.name, err)
			}
			after := faultDirSnapshot(t, sub)
			faultAssertNoChanges(t, before, after)
		})
	}
}

func TestStoreOpenCorruptOrTruncatedWALFailsClosed(t *testing.T) {
	dir := t.TempDir()
	snapDir := filepath.Join(dir, "snapshot")
	_, walPath, pageSize := faultSeedWALSnapshot(t, dir, snapDir)
	frameSize := pageSize + 24
	walBytes, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatalf("read snapshot WAL: %v", err)
	}
	if len(walBytes) <= 32+frameSize {
		t.Fatalf("snapshot WAL too small (%d bytes) for fault cases", len(walBytes))
	}

	// An exact crash-like snapshot must still open and contain committed state.
	t.Run("exact snapshot opens", func(t *testing.T) {
		sub := t.TempDir()
		for _, name := range []string{"source.db", "source.db-wal"} {
			data, err := os.ReadFile(filepath.Join(snapDir, name))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(sub, name), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		p := filepath.Join(sub, "source.db")
		s, err := Open(context.Background(), faultTestConfig(p))
		if err != nil {
			t.Fatalf("Open exact crash snapshot failed: %v", err)
		}
		defer func() { _ = s.Close() }()
		if got := queryInt(t, s, "SELECT count(*) FROM fault_wal"); got != 1 {
			t.Fatalf("exact snapshot row count = %d, want 1", got)
		}
	})

	variants := []struct {
		name   string
		breakF func(string) error
	}{
		{
			name: "corrupt WAL header",
			breakF: func(p string) error {
				return os.WriteFile(p, []byte("GARBAGE-WAL-HEADER-0123456789ABCDEF"), 0o600)
			},
		},
		{
			name: "truncated WAL mid-frame",
			breakF: func(p string) error {
				return os.Truncate(p, int64(32+frameSize/2))
			},
		},
		{
			name: "zero-length WAL",
			breakF: func(p string) error {
				return os.Truncate(p, 0)
			},
		},
		{
			name: "corrupt active frame data",
			breakF: func(p string) error {
				b := append([]byte(nil), walBytes...)
				b[32+24+10] ^= 0xff
				return os.WriteFile(p, b, 0o600)
			},
		},
		{
			name: "corrupt active frame salt",
			breakF: func(p string) error {
				b := append([]byte(nil), walBytes...)
				b[32+8] ^= 0xff
				return os.WriteFile(p, b, 0o600)
			},
		},
	}
	for i, tc := range variants {
		t.Run(tc.name, func(t *testing.T) {
			sub := filepath.Join(dir, fmt.Sprintf("variant-%d", i))
			if err := os.MkdirAll(sub, 0o700); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"source.db", "source.db-wal"} {
				data, err := os.ReadFile(filepath.Join(snapDir, name))
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(sub, name), data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			p := filepath.Join(sub, "source.db")
			if err := tc.breakF(p + "-wal"); err != nil {
				t.Fatalf("break WAL: %v", err)
			}
			before := faultDirSnapshot(t, sub)
			s, err := Open(context.Background(), faultTestConfig(p))
			if err == nil {
				_ = s.Close()
				t.Fatalf("Open succeeded with %s; SQLite must not silently discard corrupt/truncated WAL", tc.name)
			}
			if !errors.Is(err, ErrStoreCorrupt) {
				t.Fatalf("Open %s error = %v, want ErrStoreCorrupt", tc.name, err)
			}
			after := faultDirSnapshot(t, sub)
			faultAssertNoChanges(t, before, after)
		})
	}
}

func TestStoreOpenMissingDatabaseWithOther1APIStateFailsClosed(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, dir string) error
	}{
		{
			name: "audit head anchor",
			setup: func(_ *testing.T, dir string) error {
				p := filepath.Join(dir, "audit", "anchor", "head.v1.json")
				if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
					return err
				}
				return os.WriteFile(p, []byte(`{"anchor_version":1}`), 0o600)
			},
		},
		{
			name: "audit baseline",
			setup: func(_ *testing.T, dir string) error {
				p := filepath.Join(dir, "audit", "anchor", "baseline.v1.json")
				if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
					return err
				}
				return os.WriteFile(p, []byte(`{"baseline_version":1}`), 0o600)
			},
		},
		{
			name: "audit roster and history",
			setup: func(_ *testing.T, dir string) error {
				hist := filepath.Join(dir, "audit", "anchor", "history")
				if err := os.MkdirAll(hist, 0o700); err != nil {
					return err
				}
				if err := os.WriteFile(filepath.Join(hist, "roster.v1.json"), []byte(`{"roster_version":1}`), 0o600); err != nil {
					return err
				}
				return os.WriteFile(filepath.Join(hist, fmt.Sprintf("checkpoint-v%020d.json", 1)), []byte(`{"checkpoint_seq":1}`), 0o600)
			},
		},
		{
			name: "audit directory state",
			setup: func(_ *testing.T, dir string) error {
				return os.MkdirAll(filepath.Join(dir, "audit"), 0o700)
			},
		},
		{
			name: "wrapped audit root key material",
			setup: func(_ *testing.T, dir string) error {
				p := filepath.Join(dir, "keys", "audit-root.v1.json")
				if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
					return err
				}
				return os.WriteFile(p, []byte(`{"format_version":1}`), 0o600)
			},
		},
		{
			name: "wrapped vault KEK key material",
			setup: func(_ *testing.T, dir string) error {
				p := filepath.Join(dir, "keys", "vault-kek.v1.json")
				if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
					return err
				}
				return os.WriteFile(p, []byte(`{"format_version":1}`), 0o600)
			},
		},
		{
			name: "key material directory state",
			setup: func(_ *testing.T, dir string) error {
				return os.MkdirAll(filepath.Join(dir, "keys"), 0o700)
			},
		},
		{
			name: "orphan WAL without database",
			setup: func(_ *testing.T, dir string) error {
				return os.WriteFile(filepath.Join(dir, "1api.db-wal"), []byte("orphan"), 0o600)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := tc.setup(t, dir); err != nil {
				t.Fatalf("setup state: %v", err)
			}
			p := filepath.Join(dir, "1api.db")
			before := faultDirSnapshot(t, dir)
			s, err := Open(context.Background(), faultTestConfig(p))
			if err == nil {
				_ = s.Close()
				t.Fatalf("Open succeeded on missing database while %s exists; must fail closed", tc.name)
			}
			if !errors.Is(err, ErrStoreStateWithoutDatastore) {
				t.Fatalf("Open error with %s = %v, want ErrStoreStateWithoutDatastore", tc.name, err)
			}
			msg := strings.ToLower(err.Error())
			if !strings.Contains(msg, "state") {
				t.Fatalf("Open error with %s = %v, want clear state-preservation error", tc.name, err)
			}
			after := faultDirSnapshot(t, dir)
			faultAssertNoChanges(t, before, after)
		})
	}
}

func TestStoreOpenZeroLengthOrCorruptWithOtherStateFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"zero-length", nil},
		{"corrupt-header", []byte(strings.Repeat("corrupt-db-data", 64))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, "1api.db")
			if err := os.WriteFile(p, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			anchor := filepath.Join(dir, "audit", "anchor", "head.v1.json")
			if err := os.MkdirAll(filepath.Dir(anchor), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(anchor, []byte(`{"anchor_version":1}`), 0o600); err != nil {
				t.Fatal(err)
			}
			before := faultDirSnapshot(t, dir)
			s, err := Open(context.Background(), faultTestConfig(p))
			if err == nil {
				_ = s.Close()
				t.Fatalf("Open succeeded on %s database while audit anchor exists", tc.name)
			}
			if !errors.Is(err, ErrStoreCorrupt) {
				t.Fatalf("Open %s with other state error = %v, want ErrStoreCorrupt", tc.name, err)
			}
			if !errors.Is(err, ErrStoreStateWithoutDatastore) {
				t.Fatalf("Open %s with other state error = %v, want ErrStoreStateWithoutDatastore", tc.name, err)
			}
			msg := strings.ToLower(err.Error())
			if !strings.Contains(msg, "state") {
				t.Fatalf("Open %s with other state error = %v, want other-state detail", tc.name, err)
			}
			after := faultDirSnapshot(t, dir)
			faultAssertNoChanges(t, before, after)
		})
	}
}

func TestStoreOpenValidWALSnapshotStillOpens(t *testing.T) {
	dir := t.TempDir()
	dbPath, _, _ := faultSeedWALSnapshot(t, dir, filepath.Join(dir, "snapshot"))
	s, err := Open(context.Background(), faultTestConfig(dbPath))
	if err != nil {
		t.Fatalf("Open valid WAL snapshot: %v", err)
	}
	defer func() { _ = s.Close() }()
	if got := queryInt(t, s, "SELECT count(*) FROM fault_wal"); got != 1 {
		t.Fatalf("row count = %d, want 1", got)
	}
	if got := queryString(t, s, "PRAGMA integrity_check"); got != "ok" {
		t.Fatalf("integrity_check = %q, want ok", got)
	}
}
