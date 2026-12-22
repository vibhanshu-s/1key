package store

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"
)

func testConfig(t *testing.T) Config {
	t.Helper()
	cfg := Config{
		Path:        filepath.Join(t.TempDir(), "1api.db"),
		BusyTimeout: 200 * time.Millisecond,
	}
	if err := Init(context.Background(), cfg); err != nil {
		t.Fatalf("Init test store: %v", err)
	}
	return cfg
}

func TestOpenRejectsInvalidConfig(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name string
		cfg  Config
	}{
		{"empty path", Config{Path: ""}},
		{"whitespace path", Config{Path: "   "}},
		{"memory path", Config{Path: ":memory:"}},
		{"memory uri", Config{Path: "file::memory:?cache=shared"}},
		{"mode memory", Config{Path: "file:x.db?mode=memory"}},
		{"file uri prefix", Config{Path: "file:C:/tmp/x.db"}},
		{"query injection", Config{Path: filepath.Join(dir, "x?.db")}},
		{"fragment injection", Config{Path: filepath.Join(dir, "x#.db")}},
		{"negative busy timeout", Config{Path: filepath.Join(dir, "a.db"), BusyTimeout: -time.Millisecond}},
		{"sub-millisecond busy timeout", Config{Path: filepath.Join(dir, "b.db"), BusyTimeout: 500 * time.Microsecond}},
		{"too large busy timeout", Config{Path: filepath.Join(dir, "c.db"), BusyTimeout: MaxBusyTimeout + time.Millisecond}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, err := Open(context.Background(), tc.cfg)
			if err == nil {
				_ = s.Close()
				t.Fatal("expected config validation error")
			}
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("error = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

func TestOpenAppliesBaselineConfig(t *testing.T) {
	cfg := testConfig(t)
	ctx := context.Background()
	s, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() {
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()

	wantAbs, err := filepath.Abs(cfg.Path)
	if err != nil {
		t.Fatalf("Abs: %v", err)
	}
	if s.Path() != wantAbs {
		t.Errorf("Path() = %q, want %q", s.Path(), wantAbs)
	}

	var version string
	if err := s.db.QueryRowContext(ctx, "SELECT sqlite_version()").Scan(&version); err != nil {
		t.Fatalf("sqlite_version: %v", err)
	}
	if err := checkSQLiteVersion(version); err != nil {
		t.Fatalf("runtime sqlite version %q rejected: %v", version, err)
	}
	if s.SQLiteVersion() != version {
		t.Errorf("SQLiteVersion() = %q, want %q", s.SQLiteVersion(), version)
	}

	var journal string
	if err := s.db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journal); err != nil {
		t.Fatalf("PRAGMA journal_mode: %v", err)
	}
	if !strings.EqualFold(journal, "wal") {
		t.Errorf("journal_mode = %q, want wal", journal)
	}

	var synchronous int
	if err := s.db.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&synchronous); err != nil {
		t.Fatalf("PRAGMA synchronous: %v", err)
	}
	if synchronous != 2 {
		t.Errorf("synchronous = %d, want 2 (FULL)", synchronous)
	}

	var busyMS int
	if err := s.db.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busyMS); err != nil {
		t.Fatalf("PRAGMA busy_timeout: %v", err)
	}
	if busyMS != int(cfg.BusyTimeout/time.Millisecond) {
		t.Errorf("busy_timeout = %dms, want %dms", busyMS, cfg.BusyTimeout/time.Millisecond)
	}

	var integrity string
	if err := s.db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&integrity); err != nil {
		t.Fatalf("PRAGMA integrity_check: %v", err)
	}
	if integrity != "ok" {
		t.Errorf("integrity_check = %q, want ok", integrity)
	}
}

func TestBuildDSN(t *testing.T) {
	dsn := buildDSN(`C:\data dir\1api.db`, 1500*time.Millisecond)
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse DSN: %v", err)
	}
	if u.Scheme != "file" {
		t.Errorf("scheme = %q, want file", u.Scheme)
	}
	values := u.Query()
	if values.Get("_txlock") != "immediate" {
		t.Errorf("_txlock = %q, want immediate", values.Get("_txlock"))
	}
	pragmas := values["_pragma"]
	for _, want := range []string{
		"journal_mode(WAL)",
		"synchronous(FULL)",
		"busy_timeout(1500)",
	} {
		found := false
		for _, p := range pragmas {
			if p == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("DSN pragmas %v missing %q", pragmas, want)
		}
	}
	if strings.Contains(dsn, "mode=memory") {
		t.Errorf("DSN unexpectedly allows in-memory mode: %s", dsn)
	}
}

func TestSecondOpenSameProcessFailsClosedAndReleasesOnClose(t *testing.T) {
	cfg := testConfig(t)
	ctx := context.Background()
	s1, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open first: %v", err)
	}
	s2, err := Open(ctx, cfg)
	if err == nil {
		_ = s2.Close()
		t.Fatal("second Open succeeded, want ErrStoreLocked")
	}
	if !errors.Is(err, ErrStoreLocked) {
		t.Fatalf("second Open error = %v, want ErrStoreLocked", err)
	}
	if err := s1.Close(); err != nil {
		t.Fatalf("Close first: %v", err)
	}
	s3, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open after close: %v", err)
	}
	if err := s3.Close(); err != nil {
		t.Fatalf("Close after reopen: %v", err)
	}
}

func TestSecondProcessFailsClosed(t *testing.T) {
	cfg := testConfig(t)
	s, err := Open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	cmd := exec.Command(os.Args[0], "-test.run=^TestStoreHelperProcess$")
	cmd.Env = append(os.Environ(),
		"STORE_TEST_HELPER=expect-locked",
		"STORE_TEST_PATH="+cfg.Path,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("second-process helper failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "SECOND_PROCESS_LOCKED_OK") {
		t.Fatalf("second-process helper output missing confirmation:\n%s", out)
	}
}

func TestBusyTimeoutFailsClosed(t *testing.T) {
	cfg := testConfig(t)
	cfg.BusyTimeout = 60 * time.Millisecond
	ctx := context.Background()
	s, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	if _, err := s.db.ExecContext(ctx, "CREATE TABLE busy_probe(n INTEGER NOT NULL)"); err != nil {
		t.Fatalf("create probe table: %v", err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestStoreHelperProcess$")
	cmd.Env = append(os.Environ(),
		"STORE_TEST_HELPER=hold-sqlite-write",
		"STORE_TEST_PATH="+cfg.Path,
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	lineCh := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(stdout).ReadString('\n')
		lineCh <- strings.TrimSpace(line)
	}()
	select {
	case line := <-lineCh:
		if line != "READY" {
			t.Fatalf("helper readiness line = %q, want READY", line)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for helper to hold SQLite write lock")
	}

	start := time.Now()
	err = s.WriteTx(ctx, func(tx *sql.Tx) error {
		_, execErr := tx.ExecContext(ctx, "INSERT INTO busy_probe(n) VALUES (2)")
		return execErr
	})
	elapsed := time.Since(start)

	if !errors.Is(err, ErrStoreBusy) {
		t.Fatalf("WriteTx error = %v, want ErrStoreBusy", err)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("busy timeout handling was not bounded: elapsed %s", elapsed)
	}
}

func TestCorruptDatabaseFailsClosed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "corrupt.db")
	if err := os.WriteFile(path, bytes.Repeat([]byte("not a sqlite database!!"), 256), 0o600); err != nil {
		t.Fatalf("write corrupt database: %v", err)
	}
	ctx := context.Background()
	s, err := Open(ctx, Config{Path: path, BusyTimeout: 100 * time.Millisecond})
	if err == nil {
		_ = s.Close()
		t.Fatal("Open succeeded on corrupt database, want ErrStoreCorrupt")
	}
	if !errors.Is(err, ErrStoreCorrupt) {
		t.Fatalf("Open corrupt database error = %v, want ErrStoreCorrupt", err)
	}

	// A failed Open must not leave the process lock held or SQLite files pinned.
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove corrupt database: %v", err)
	}
	cfg := Config{Path: path, BusyTimeout: 100 * time.Millisecond}
	if s2, err := Open(ctx, cfg); err == nil {
		_ = s2.Close()
		t.Fatal("Open after removing corrupt database succeeded; missing datastore must fail closed as not initialized")
	} else if !errors.Is(err, ErrStoreNotInitialized) {
		t.Fatalf("Open missing datastore error = %v, want ErrStoreNotInitialized", err)
	}
	if err := Init(ctx, cfg); err != nil {
		t.Fatalf("Init after failed corrupt Open: %v", err)
	}
	s2, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open after failed corrupt Open + Init: %v", err)
	}
	if err := s2.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestReadOnlyDatabaseFailsClosed(t *testing.T) {
	cfg := testConfig(t)
	ctx := context.Background()
	s, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(cfg.Path, 0o666) })
	if err := os.Chmod(cfg.Path, 0o444); err != nil {
		t.Skipf("chmod not supported on this filesystem: %v", err)
	}

	s2, err := Open(ctx, cfg)
	if err == nil {
		_ = s2.Close()
		t.Fatal("Open succeeded on read-only database, want ErrStoreReadOnly")
	}
	if !errors.Is(err, ErrStoreReadOnly) {
		t.Fatalf("Open read-only database error = %v, want ErrStoreReadOnly", err)
	}
	if runtime.GOOS == "windows" {
		// Ensure read-only attribute did not bypass the check via ErrStoreIO.
		if !errors.Is(err, ErrStoreReadOnly) {
			t.Fatalf("Windows read-only mapping = %v", err)
		}
	}
}

func TestMissingDirectoryFailsClosed(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist", "1api.db")
	s, err := Open(context.Background(), Config{Path: missing, BusyTimeout: 100 * time.Millisecond})
	if err == nil {
		_ = s.Close()
		t.Fatal("Open succeeded with missing data directory")
	}
	if !errors.Is(err, ErrStoreIO) {
		t.Fatalf("Open missing directory error = %v, want ErrStoreIO", err)
	}
}

func TestConcurrentWritersSerialized(t *testing.T) {
	cfg := testConfig(t)
	cfg.BusyTimeout = 2 * time.Second
	ctx := context.Background()
	s, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "CREATE TABLE counter(id INTEGER PRIMARY KEY, n INTEGER NOT NULL)"); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO counter(id, n) VALUES (1, 0)")
		return err
	}); err != nil {
		t.Fatalf("initialize counter: %v", err)
	}

	const workers = 8
	const incrementsPerWorker = 25
	var wg sync.WaitGroup
	errCh := make(chan error, workers*incrementsPerWorker)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < incrementsPerWorker; i++ {
				err := s.WriteTx(ctx, func(tx *sql.Tx) error {
					_, err := tx.ExecContext(ctx, "UPDATE counter SET n = n + 1 WHERE id = 1")
					return err
				})
				if err != nil {
					errCh <- err
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Errorf("WriteTx failed under serialized single writer: %v", err)
	}

	var got int
	if err := s.db.QueryRowContext(ctx, "SELECT n FROM counter WHERE id = 1").Scan(&got); err != nil {
		t.Fatalf("read counter: %v", err)
	}
	if want := workers * incrementsPerWorker; got != want {
		t.Errorf("counter = %d, want %d", got, want)
	}
}

func TestNetworkFilesystemRefused(t *testing.T) {
	ctx := context.Background()
	for _, p := range []string{`\\server\share\1api.db`, "//server/share/1api.db"} {
		s, err := Open(ctx, Config{Path: p, BusyTimeout: 100 * time.Millisecond})
		if err == nil {
			_ = s.Close()
			t.Fatalf("Open(%q) succeeded, want ErrNetworkFilesystem", p)
		}
		if !errors.Is(err, ErrNetworkFilesystem) {
			t.Errorf("Open(%q) error = %v, want ErrNetworkFilesystem", p, err)
		}
	}
	if err := checkFilesystem(t.TempDir()); err != nil {
		t.Errorf("checkFilesystem(local temp dir) = %v, want nil", err)
	}
}

func TestClosedStoreFailsClosed(t *testing.T) {
	cfg := testConfig(t)
	ctx := context.Background()
	s, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	err = s.WriteTx(ctx, func(*sql.Tx) error { return nil })
	if !errors.Is(err, ErrStoreClosed) {
		t.Errorf("WriteTx on closed store = %v, want ErrStoreClosed", err)
	}
}

func TestPinnedDependencyVersionsMatchBuildInfo(t *testing.T) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("debug.ReadBuildInfo unavailable")
	}
	want := map[string]string{
		"modernc.org/sqlite": PinnedModerncSQLiteVersion,
		"modernc.org/libc":   PinnedModerncLibcVersion,
	}
	got := make(map[string]string, len(want))
	for _, dep := range info.Deps {
		if _, tracked := want[dep.Path]; !tracked {
			continue
		}
		version := dep.Version
		if dep.Replace != nil {
			version = dep.Replace.Version
		}
		got[dep.Path] = version
	}
	for mod, wantVersion := range want {
		if got[mod] != wantVersion {
			t.Errorf("build info %s version = %q, want pinned %q", mod, got[mod], wantVersion)
		}
	}
}

func TestSBOMAndMigrationDocsRecordPinsAndPath(t *testing.T) {
	root := storeModuleRoot(t)
	sbom, err := os.ReadFile(filepath.Join(root, "docs", "SBOM.md"))
	if err != nil {
		t.Fatalf("read docs/SBOM.md: %v", err)
	}
	for _, want := range []string{
		"modernc.org/sqlite",
		PinnedModerncSQLiteVersion,
		"modernc.org/libc",
		PinnedModerncLibcVersion,
		"3.54.1",
	} {
		if !strings.Contains(string(sbom), want) {
			t.Errorf("docs/SBOM.md missing %q", want)
		}
	}

	storeDoc, err := os.ReadFile(filepath.Join(root, "docs", "STORE.md"))
	if err != nil {
		t.Fatalf("read docs/STORE.md: %v", err)
	}
	for _, want := range []string{
		"SQLite", "Postgres", "preserving ids", "hash chain", "ciphertext", "NOT RUN",
	} {
		if !strings.Contains(string(storeDoc), want) {
			t.Errorf("docs/STORE.md missing %q", want)
		}
	}
}

// TestStoreHelperProcess is invoked as a subprocess by the second-process and
// busy-timeout tests. It is a no-op during normal test runs.
func TestStoreHelperProcess(t *testing.T) {
	mode := os.Getenv("STORE_TEST_HELPER")
	if mode == "" {
		return
	}
	path := os.Getenv("STORE_TEST_PATH")

	switch mode {
	case "expect-locked":
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		s, err := Open(ctx, Config{Path: path, BusyTimeout: 100 * time.Millisecond})
		if err == nil {
			_ = s.Close()
			fmt.Println("HELPER_UNEXPECTED_SUCCESS")
			os.Exit(2)
		}
		if !errors.Is(err, ErrStoreLocked) {
			fmt.Printf("HELPER_WRONG_ERROR: %v\n", err)
			os.Exit(3)
		}
		fmt.Println("SECOND_PROCESS_LOCKED_OK")
		os.Exit(0)

	case "hold-sqlite-write":
		db, err := sql.Open("sqlite", buildDSN(path, 100*time.Millisecond))
		if err != nil {
			fmt.Printf("HELPER_OPEN_ERROR: %v\n", err)
			os.Exit(4)
		}
		if _, err := db.Exec("CREATE TABLE IF NOT EXISTS busy_probe(n INTEGER NOT NULL)"); err != nil {
			fmt.Printf("HELPER_SCHEMA_ERROR: %v\n", err)
			os.Exit(5)
		}
		tx, err := db.Begin()
		if err != nil {
			fmt.Printf("HELPER_BEGIN_ERROR: %v\n", err)
			os.Exit(6)
		}
		if _, err := tx.Exec("INSERT INTO busy_probe(n) VALUES (1)"); err != nil {
			fmt.Printf("HELPER_INSERT_ERROR: %v\n", err)
			os.Exit(7)
		}
		fmt.Println("READY")
		time.Sleep(15 * time.Second)
		_ = tx.Rollback()
		_ = db.Close()
		os.Exit(0)
	}
}
