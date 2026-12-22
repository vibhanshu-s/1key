package store

// tests for explicit Init, on-demand full integrity_check API and
// fail-closed error hygiene.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func initCfg(path string) Config {
	return Config{Path: path, BusyTimeout: 500 * time.Millisecond}
}

func fileSHA256(t *testing.T, path string) [32]byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return sha256.Sum256(data)
}

func listTempOrSidecarFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir %s: %v", dir, err)
	}
	var bad []string
	for _, e := range entries {
		name := e.Name()
		if strings.Contains(name, ".tmp") || strings.HasSuffix(name, "-wal") || strings.HasSuffix(name, "-shm") {
			bad = append(bad, name)
		}
	}
	return bad
}

func TestInitExplicitCreatesUsableStoreAndRefusesRepeat(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "1api.db")
	cfg := initCfg(path)

	if err := Init(ctx, cfg); err != nil {
		t.Fatalf("Init: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat initialized db: %v", err)
	}
	if info.Size() <= 0 {
		t.Fatalf("initialized database size = %d, want > 0", info.Size())
	}
	if bad := listTempOrSidecarFiles(t, dir); len(bad) > 0 {
		t.Fatalf("Init left temporary/sidecar files behind: %v", bad)
	}
	firstHash := fileSHA256(t, path)

	// Repeated Init must be refused without modifying the database.
	err = Init(ctx, cfg)
	if !errors.Is(err, ErrStoreAlreadyInitialized) {
		t.Fatalf("second Init error = %v, want ErrStoreAlreadyInitialized", err)
	}
	if got := fileSHA256(t, path); got != firstHash {
		t.Fatal("refused repeated Init modified the database file")
	}
	if bad := listTempOrSidecarFiles(t, dir); len(bad) > 0 {
		t.Fatalf("refused Init left temporary/sidecar files behind: %v", bad)
	}

	// The explicitly initialized store opens, passes integrity checks and works.
	s, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open after Init: %v", err)
	}
	if err := s.IntegrityCheck(ctx); err != nil {
		_ = s.Close()
		t.Fatalf("IntegrityCheck on fresh store: %v", err)
	}
	if err := s.CheckIntegrity(ctx); err != nil {
		_ = s.Close()
		t.Fatalf("CheckIntegrity on fresh store: %v", err)
	}
	if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "CREATE TABLE init_probe(id INTEGER PRIMARY KEY, value TEXT NOT NULL)"); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO init_probe(id, value) VALUES (1, 'ok')")
		return err
	}); err != nil {
		_ = s.Close()
		t.Fatalf("WriteTx on initialized store: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	s2, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("reopen initialized store: %v", err)
	}
	defer func() { _ = s2.Close() }()
	if got := queryString(t, s2, "SELECT value FROM init_probe WHERE id = 1"); got != "ok" {
		t.Fatalf("row after reopen = %q, want ok", got)
	}
	if err := s2.IntegrityCheck(ctx); err != nil {
		t.Fatalf("IntegrityCheck after reopen: %v", err)
	}
	if err := s2.Close(); err != nil {
		t.Fatalf("Close reopened: %v", err)
	}
	if err := s2.IntegrityCheck(ctx); !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("IntegrityCheck on closed store = %v, want ErrStoreClosed", err)
	}
}

func TestInitRefusesExistingDatabaseOrOtherState(t *testing.T) {
	ctx := context.Background()

	t.Run("zero-length database exists", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "1api.db")
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		before := faultDirSnapshot(t, dir)
		if err := Init(ctx, initCfg(path)); !errors.Is(err, ErrStoreAlreadyInitialized) {
			t.Fatalf("Init over zero-length database = %v, want ErrStoreAlreadyInitialized", err)
		}
		faultAssertNoChanges(t, before, faultDirSnapshot(t, dir))
	})

	t.Run("corrupt database exists", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "1api.db")
		if err := os.WriteFile(path, []byte("not a database"), 0o600); err != nil {
			t.Fatal(err)
		}
		before := faultDirSnapshot(t, dir)
		if err := Init(ctx, initCfg(path)); !errors.Is(err, ErrStoreAlreadyInitialized) {
			t.Fatalf("Init over corrupt database = %v, want ErrStoreAlreadyInitialized", err)
		}
		faultAssertNoChanges(t, before, faultDirSnapshot(t, dir))
	})

	stateCases := []struct {
		name  string
		setup func(t *testing.T, dir string) error
	}{
		{
			name: "audit anchor head",
			setup: func(_ *testing.T, dir string) error {
				p := filepath.Join(dir, "audit", "anchor", "head.v1.json")
				if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
					return err
				}
				return os.WriteFile(p, []byte(`{"anchor_version":1}`), 0o600)
			},
		},
		{
			name: "wrapped root key material",
			setup: func(_ *testing.T, dir string) error {
				p := filepath.Join(dir, "keys", "audit-root.v1.json")
				if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
					return err
				}
				return os.WriteFile(p, []byte(`{"format_version":1}`), 0o600)
			},
		},
		{
			name: "orphan WAL sidecar",
			setup: func(_ *testing.T, dir string) error {
				return os.WriteFile(filepath.Join(dir, "1api.db-wal"), []byte("orphan"), 0o600)
			},
		},
	}
	for _, tc := range stateCases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := tc.setup(t, dir); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "1api.db")
			before := faultDirSnapshot(t, dir)
			if err := Init(ctx, initCfg(path)); !errors.Is(err, ErrStoreAlreadyInitialized) {
				t.Fatalf("Init with existing state (%s) = %v, want ErrStoreAlreadyInitialized", tc.name, err)
			}
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("refused Init created a database file: err=%v", err)
			}
			faultAssertNoChanges(t, before, faultDirSnapshot(t, dir))
		})
	}
}

func TestInitCreatesMissingDataDirectory(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dir := filepath.Join(root, "nested", "data")
	path := filepath.Join(dir, "1api.db")
	if err := Init(ctx, initCfg(path)); err != nil {
		t.Fatalf("Init with missing data directory: %v", err)
	}
	s, err := Open(ctx, initCfg(path))
	if err != nil {
		t.Fatalf("Open after Init created data dir: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestInitFailureLeavesNoPartialDatabaseFiles(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	blocker := filepath.Join(root, "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(blocker, "1api.db")
	before := faultDirSnapshot(t, root)
	if err := Init(ctx, initCfg(path)); err == nil {
		t.Fatal("Init succeeded when data-directory parent is a regular file")
	}
	faultAssertNoChanges(t, before, faultDirSnapshot(t, root))
}

func TestInitCleansStaleTempFilesFromPriorHardKill(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{".1api-init-stale.tmp", ".1api-init-stale.tmp-wal", ".1api-init-stale.tmp-shm"} {
		if err := os.WriteFile(filepath.Join(dataDir, name), []byte("stale"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dataDir, "1api.db")
	if err := Init(ctx, initCfg(path)); err != nil {
		t.Fatalf("Init with stale temp files: %v", err)
	}
	for _, name := range []string{".1api-init-stale.tmp", ".1api-init-stale.tmp-wal", ".1api-init-stale.tmp-shm"} {
		if _, err := os.Stat(filepath.Join(dataDir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stale init temp file %s was not cleaned: err=%v", name, err)
		}
	}
	s, err := Open(ctx, initCfg(path))
	if err != nil {
		t.Fatalf("Open after Init cleaned stale temps: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestInitFailureWithCanceledContextLeavesNoPartialState(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	path := filepath.Join(dataDir, "1api.db")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Init(ctx, initCfg(path)); err == nil {
		t.Fatal("Init with canceled context succeeded, want fail-closed error")
	}
	before := faultDirSnapshot(t, root)
	for rel := range before {
		if strings.Contains(rel, ".tmp") || strings.HasSuffix(rel, "1api.db") || strings.HasSuffix(rel, "1api.db.lock") || strings.HasSuffix(rel, "-wal") || strings.HasSuffix(rel, "-shm") {
			t.Fatalf("failed Init left partial state entry %q in %v", rel, before)
		}
	}
}

func TestOpenRefusesValidSQLiteDatabaseWithoutInitMarker(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "raw.db")
	raw, err := sql.Open("sqlite", buildDSN(path, time.Second))
	if err != nil {
		t.Fatalf("sql.Open raw: %v", err)
	}
	raw.SetMaxOpenConns(1)
	if _, err := raw.ExecContext(ctx, "CREATE TABLE raw_only(x INTEGER)"); err != nil {
		_ = raw.Close()
		t.Fatalf("create raw schema: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw: %v", err)
	}
	before := faultDirSnapshot(t, dir)
	s, err := Open(ctx, initCfg(path))
	if err == nil {
		_ = s.Close()
		t.Fatal("Open accepted a valid SQLite database that was not explicitly initialized by store.Init")
	}
	if !errors.Is(err, ErrStoreNotInitialized) {
		t.Fatalf("Open uninitialized SQLite database error = %v, want ErrStoreNotInitialized", err)
	}
	faultAssertNoChanges(t, before, faultDirSnapshot(t, dir))
}

func TestFailClosedErrorsDoNotLeakPathsOrRawSQLiteDetails(t *testing.T) {
	ctx := context.Background()
	const canary = "CANARY_T046_PATH_f4b2c9"
	root := t.TempDir()
	dir := filepath.Join(root, canary)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "1api.db")

	// Missing database.
	_, err := Open(ctx, initCfg(path))
	if err == nil || !errors.Is(err, ErrStoreNotInitialized) {
		t.Fatalf("Open missing error = %v, want ErrStoreNotInitialized", err)
	}
	if strings.Contains(err.Error(), canary) || strings.Contains(err.Error(), dir) {
		t.Fatalf("missing-db error leaked path: %v", err)
	}

	assertNoRawSQLiteDetail := func(t *testing.T, err error) {
		t.Helper()
		if strings.Contains(err.Error(), canary) || strings.Contains(err.Error(), dir) {
			t.Fatalf("error leaked filesystem path: %v", err)
		}
		lower := strings.ToLower(err.Error())
		for _, forbidden := range []string{"(26)", "file is not a database", "malformed", "sqlite_"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("error leaked raw SQLite detail %q: %v", forbidden, err)
			}
		}
	}

	// Zero-length database.
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Open(ctx, initCfg(path))
	if err == nil || !errors.Is(err, ErrStoreCorrupt) {
		t.Fatalf("Open zero-length error = %v, want ErrStoreCorrupt", err)
	}
	assertNoRawSQLiteDetail(t, err)

	// Corrupt database header.
	if err := os.WriteFile(path, []byte(strings.Repeat("not-a-database!", 128)), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Open(ctx, initCfg(path))
	if err == nil || !errors.Is(err, ErrStoreCorrupt) {
		t.Fatalf("Open corrupt error = %v, want ErrStoreCorrupt", err)
	}
	assertNoRawSQLiteDetail(t, err)

	// Missing database with existing 1Key state.
	dir2 := filepath.Join(root, canary+"-state")
	anchor := filepath.Join(dir2, "audit", "anchor", "head.v1.json")
	if err := os.MkdirAll(filepath.Dir(anchor), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(anchor, []byte(`{"anchor_version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Open(ctx, initCfg(filepath.Join(dir2, "1api.db")))
	if err == nil || !errors.Is(err, ErrStoreStateWithoutDatastore) {
		t.Fatalf("Open missing-with-state error = %v, want ErrStoreStateWithoutDatastore", err)
	}
	if strings.Contains(err.Error(), canary) {
		t.Fatalf("state error leaked path: %v", err)
	}
}
