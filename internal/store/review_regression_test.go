package store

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

func TestWriteTxMapsCallbackErrors(t *testing.T) {
	cfg := testConfig(t)
	ctx := context.Background()
	s, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	// A real SQLite error returned by the callback must map to a store sentinel.
	err = s.WriteTx(ctx, func(tx *sql.Tx) error {
		_, execErr := tx.ExecContext(ctx, "INSERT INTO table_that_does_not_exist VALUES (1)")
		return execErr
	})
	if err == nil {
		t.Fatal("expected callback SQLite error, got nil")
	}
	if !errors.Is(err, ErrStoreIO) {
		t.Fatalf("callback SQLite error = %v, want errors.Is(ErrStoreIO)", err)
	}

	// A SQLite busy error from the callback maps to ErrStoreBusy.
	err = s.WriteTx(ctx, func(*sql.Tx) error {
		return fakeCodeError{code: 5, msg: "synthetic callback busy"}
	})
	if !errors.Is(err, ErrStoreBusy) {
		t.Fatalf("callback busy error = %v, want errors.Is(ErrStoreBusy)", err)
	}

	// Existing store sentinels must pass through unchanged.
	if err := s.WriteTx(ctx, func(*sql.Tx) error { return ErrStoreCorrupt }); err != ErrStoreCorrupt {
		t.Fatalf("direct sentinel = %v (%T), want exact ErrStoreCorrupt unchanged", err, err)
	}
	wrapped := fmt.Errorf("callback context: %w", ErrStoreBusy)
	if err := s.WriteTx(ctx, func(*sql.Tx) error { return wrapped }); err != wrapped {
		t.Fatalf("wrapped sentinel = %v, want original error unchanged", err)
	}
}

func TestResolveDatastorePathAndMissingParentClassification(t *testing.T) {
	dir := t.TempDir()
	missingPath := filepath.Join(dir, "missing", "sub", "1api.db")

	ancestor, err := nearestExistingAncestor(filepath.Dir(missingPath))
	if err != nil {
		t.Fatalf("nearestExistingAncestor: %v", err)
	}
	if !samePath(ancestor, dir) {
		t.Errorf("nearestExistingAncestor = %q, want %q", ancestor, dir)
	}

	resolved, err := resolveDatastorePath(missingPath)
	if err != nil {
		t.Fatalf("resolveDatastorePath: %v", err)
	}
	cleanDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatalf("EvalSymlinks temp dir: %v", err)
	}
	want := filepath.Join(cleanDir, "missing", "sub", "1api.db")
	if !samePath(resolved, want) {
		t.Errorf("resolveDatastorePath = %q, want %q", resolved, want)
	}

	// Missing probe paths classify as a store I/O failure (ErrStoreIO), not as
	// a network filesystem; unverifiable probes fail closed as network FS.
	if err := classifyFilesystemProbeError(os.ErrNotExist); !errors.Is(err, ErrStoreIO) {
		t.Errorf("classifyFilesystemProbeError(not exist) = %v, want ErrStoreIO", err)
	}
	if err := classifyFilesystemProbeError(errors.New("unexpected statfs failure")); !errors.Is(err, ErrNetworkFilesystem) {
		t.Errorf("classifyFilesystemProbeError(other) = %v, want ErrNetworkFilesystem", err)
	}
}

func TestOpenMissingDirectoryIsStoreIO(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing-parent", "1api.db")
	s, err := Open(context.Background(), Config{Path: missing, BusyTimeout: 100 * time.Millisecond})
	if err == nil {
		_ = s.Close()
		t.Fatal("Open succeeded with missing parent directory")
	}
	if !errors.Is(err, ErrStoreIO) {
		t.Fatalf("Open missing directory error = %v, want ErrStoreIO", err)
	}
}

func TestOpenResolvesSymlinkedDirectory(t *testing.T) {
	target := t.TempDir()
	linkParent := t.TempDir()
	linkDir := filepath.Join(linkParent, "linked-data")
	if err := os.Symlink(target, linkDir); err != nil {
		t.Skipf("directory symlink creation unavailable (Windows privilege?): %v", err)
	}
	cfg := Config{
		Path:        filepath.Join(linkDir, "1api.db"),
		BusyTimeout: 100 * time.Millisecond,
	}
	if err := Init(context.Background(), cfg); err != nil {
		t.Fatalf("Init via symlinked directory: %v", err)
	}
	s, err := Open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Open via symlinked directory: %v", err)
	}
	defer func() { _ = s.Close() }()

	resolvedTarget, err := filepath.EvalSymlinks(target)
	if err != nil {
		t.Fatalf("EvalSymlinks target: %v", err)
	}
	want := filepath.Join(resolvedTarget, "1api.db")
	if !samePath(s.Path(), want) {
		t.Errorf("Store.Path() = %q, want resolved target %q", s.Path(), want)
	}
}

func TestSymlinkedDatabaseFileRefused(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.db")
	if err := os.WriteFile(target, []byte("not used"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	linkPath := filepath.Join(t.TempDir(), "link.db")
	if err := os.Symlink(target, linkPath); err != nil {
		t.Skipf("file symlink creation unavailable (Windows privilege?): %v", err)
	}
	s, err := Open(context.Background(), Config{Path: linkPath, BusyTimeout: 100 * time.Millisecond})
	if err == nil {
		_ = s.Close()
		t.Fatal("Open succeeded on symlinked database path")
	}
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("Open symlinked database error = %v, want ErrInvalidConfig", err)
	}
}

func TestSymlinkedLockFileRefused(t *testing.T) {
	cfg := Config{
		Path:        filepath.Join(t.TempDir(), "1api.db"),
		BusyTimeout: 100 * time.Millisecond,
	}
	if err := Init(context.Background(), cfg); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if err := os.Remove(cfg.Path + ".lock"); err != nil {
		t.Fatalf("remove initialized lock file: %v", err)
	}
	target := filepath.Join(t.TempDir(), "lock-target.txt")
	if err := os.WriteFile(target, []byte("sentinel"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	if err := os.Chmod(target, 0o644); err != nil {
		t.Fatalf("chmod target: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(target, 0o666) })
	lockPath := cfg.Path + ".lock"
	if err := os.Symlink(target, lockPath); err != nil {
		t.Skipf("lock symlink creation unavailable (Windows privilege?): %v", err)
	}
	s, err := Open(context.Background(), cfg)
	if err == nil {
		_ = s.Close()
		t.Fatal("Open succeeded with symlinked lock file")
	}
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("Open symlinked lock error = %v, want ErrInvalidConfig", err)
	}
	if info, statErr := os.Stat(target); statErr == nil {
		if perm := info.Mode().Perm(); perm != 0o644 {
			t.Errorf("target permissions = %o, want 0644 unchanged; code must not chmod through symlink", perm)
		}
	}
}

func TestLockCreationFailureFailsClosed(t *testing.T) {
	cfg := Config{
		Path:        filepath.Join(t.TempDir(), "1api.db"),
		BusyTimeout: 100 * time.Millisecond,
	}
	if err := Init(context.Background(), cfg); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if err := os.Remove(cfg.Path + ".lock"); err != nil {
		t.Fatalf("remove initialized lock file: %v", err)
	}
	if err := os.Mkdir(cfg.Path+".lock", 0o700); err != nil {
		t.Fatalf("create directory at lock path: %v", err)
	}
	s, err := Open(context.Background(), cfg)
	if err == nil {
		_ = s.Close()
		t.Fatal("Open succeeded when lock file could not be created/opened")
	}
	if !errors.Is(err, ErrStoreIO) && !errors.Is(err, ErrStoreReadOnly) {
		t.Fatalf("lock creation failure = %v, want ErrStoreIO or ErrStoreReadOnly", err)
	}
}

func TestInitializeRejectsConfigMismatch(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "raw.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("sql.Open raw: %v", err)
	}
	defer func() { _ = raw.Close() }()
	raw.SetMaxOpenConns(1)
	if _, err := raw.Exec("CREATE TABLE probe(x INTEGER)"); err != nil {
		t.Fatalf("init raw database: %v", err)
	}
	s := &Store{db: raw, busyTimeout: time.Second}
	if err := s.initialize(context.Background()); !errors.Is(err, ErrConfigNotApplied) {
		t.Fatalf("initialize on non-baseline database = %v, want ErrConfigNotApplied", err)
	}
}

func TestWriteTxNilContext(t *testing.T) {
	cfg := testConfig(t)
	s, err := Open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	if err := s.WriteTx(nil, func(tx *sql.Tx) error {
		_, execErr := tx.ExecContext(context.Background(), "CREATE TABLE nil_ctx_probe(x INTEGER)")
		return execErr
	}); err != nil {
		t.Fatalf("WriteTx(nil ctx): %v", err)
	}
}

func TestCloseRetainsLockOnDatabaseCloseFailure(t *testing.T) {
	cfg := testConfig(t)
	ctx := context.Background()
	s, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	s.closeDatabase = func() error { return errors.New("injected db close failure") }

	err = s.Close()
	if err == nil || !errors.Is(err, ErrStoreIO) {
		t.Fatalf("Close with failing database close = %v, want ErrStoreIO", err)
	}

	// Lock must be retained (fail closed) while the database handle failed to close.
	s2, err := Open(ctx, cfg)
	if err == nil {
		_ = s2.Close()
		t.Fatal("second Open succeeded; process lock was released despite db.Close failure")
	}
	if !errors.Is(err, ErrStoreLocked) {
		t.Fatalf("second Open error = %v, want ErrStoreLocked", err)
	}

	// Operations on the closing/closed store fail closed.
	if werr := s.WriteTx(ctx, func(*sql.Tx) error { return nil }); !errors.Is(werr, ErrStoreClosed) {
		t.Fatalf("WriteTx after failed Close = %v, want ErrStoreClosed", werr)
	}

	// A subsequent Close attempt can succeed and release the lock.
	s.closeDatabase = nil
	if err := s.Close(); err != nil {
		t.Fatalf("retry Close: %v", err)
	}
	s3, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open after successful retry Close: %v", err)
	}
	if err := s3.Close(); err != nil {
		t.Fatalf("Close reopened store: %v", err)
	}
}

func TestBuildDSNNoMemory(t *testing.T) {
	dsn := buildDSN(filepath.Join(t.TempDir(), "x.db"), time.Second)
	lower := strings.ToLower(dsn)
	if strings.Contains(lower, "mode=memory") || strings.Contains(lower, ":memory:") {
		t.Fatalf("DSN unexpectedly references memory: %s", dsn)
	}
}
