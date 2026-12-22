package store

// residual R-02 follow-up tests:
//   - WAL validation opens a no-follow handle, re-checks via fstat and fails
//     closed if the path is swapped to a symlink, disappears or resolves to a
//     different file (handle/file mismatch, target swap/TOCTOU);
//   - Init stale-temp cleanup is scoped to the target datastore so a
//     concurrent Init for a different filename in the same data directory does
//     not delete another active Init's temporary database;
//   - docs/errors wording does not overclaim stale-tail tamper detection or
//     contradict the safe-error contract.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func t048CopyFile(t *testing.T, src, dst string) {
	t.Helper()
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read %s: %v", src, err)
	}
	if err := os.WriteFile(dst, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", dst, err)
	}
}

func TestT048WALValidationRejectsPathSwapAndHandleMismatch(t *testing.T) {
	dir := t.TempDir()
	snapDir := filepath.Join(dir, "snap")
	_, snapWAL, pageSize := faultSeedWALSnapshot(t, dir, snapDir)
	walBytes, err := os.ReadFile(snapWAL)
	if err != nil {
		t.Fatalf("read snapshot WAL: %v", err)
	}
	if len(walBytes) == 0 {
		t.Fatal("snapshot WAL is empty")
	}

	// Baseline: the unmodified snapshot WAL validates.
	if err := validateWALFile(snapWAL, pageSize, false); err != nil {
		t.Fatalf("baseline validateWALFile: %v", err)
	}

	symlinkProbe := filepath.Join(dir, "symlink-probe")
	symlinkOK := true
	if err := os.Symlink(snapWAL, symlinkProbe); err != nil {
		symlinkOK = false
	} else {
		_ = os.Remove(symlinkProbe)
	}

	t.Run("hardlink swap to different valid file during validation", func(t *testing.T) {
		sub := t.TempDir()
		walPath := filepath.Join(sub, "source.db-wal")
		t048CopyFile(t, snapWAL, walPath)
		other := filepath.Join(sub, "other-valid-wal.bin")
		t048CopyFile(t, snapWAL, other)

		var hookErr error
		hook := func(p string) {
			if err := os.Remove(p); err != nil {
				hookErr = err
				return
			}
			hookErr = os.Link(other, p)
		}
		err := validateWALFileHook(walPath, pageSize, false, hook)
		if hookErr != nil {
			t.Fatalf("swap hook failed: %v", hookErr)
		}
		if err == nil {
			t.Fatal("validateWALFile accepted a WAL path swapped to a different (same-content) file during validation; handle/file mismatch must fail closed")
		}
		if !errors.Is(err, ErrStoreIO) {
			t.Fatalf("handle/file mismatch error = %v, want ErrStoreIO", err)
		}
		if strings.Contains(err.Error(), sub) {
			t.Fatalf("handle/file mismatch error leaked path: %v", err)
		}
	})

	t.Run("WAL path removed during validation", func(t *testing.T) {
		sub := t.TempDir()
		walPath := filepath.Join(sub, "source.db-wal")
		t048CopyFile(t, snapWAL, walPath)

		var hookErr error
		hook := func(p string) { hookErr = os.Remove(p) }
		err := validateWALFileHook(walPath, pageSize, false, hook)
		if hookErr != nil {
			t.Fatalf("remove hook failed: %v", hookErr)
		}
		if err == nil {
			t.Fatal("validateWALFile accepted a WAL path removed during validation; must fail closed")
		}
		if !errors.Is(err, ErrStoreIO) {
			t.Fatalf("removed-path error = %v, want ErrStoreIO", err)
		}
	})

	t.Run("WAL path swapped to symlink during validation", func(t *testing.T) {
		if !symlinkOK {
			t.Skip("file symlink creation unavailable (Windows privilege?)")
		}
		sub := t.TempDir()
		walPath := filepath.Join(sub, "source.db-wal")
		t048CopyFile(t, snapWAL, walPath)
		target := filepath.Join(sub, "target-wal.bin")
		t048CopyFile(t, snapWAL, target)

		var hookErr error
		hook := func(p string) {
			if err := os.Remove(p); err != nil {
				hookErr = err
				return
			}
			hookErr = os.Symlink(target, p)
		}
		err := validateWALFileHook(walPath, pageSize, false, hook)
		if hookErr != nil {
			t.Fatalf("symlink swap hook failed: %v", hookErr)
		}
		if err == nil {
			t.Fatal("validateWALFile accepted a WAL path swapped to a symlink during validation")
		}
		if !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("symlink swap error = %v, want ErrInvalidConfig", err)
		}
	})
}

func TestT048OpenRefusesSymlinkedWALFile(t *testing.T) {
	dir := t.TempDir()
	snapDir := filepath.Join(dir, "snap")
	dbPath, walPath, _ := faultSeedWALSnapshot(t, dir, snapDir)

	target := filepath.Join(t.TempDir(), "target-wal.bin")
	t048CopyFile(t, walPath, target)
	if err := os.Remove(walPath); err != nil {
		t.Fatalf("remove snapshot WAL: %v", err)
	}
	if err := os.Symlink(target, walPath); err != nil {
		t.Skipf("file symlink creation unavailable (Windows privilege?): %v", err)
	}
	targetHashBefore := fileSHA256(t, target)
	dbHashBefore := fileSHA256(t, dbPath)

	s, err := Open(context.Background(), faultTestConfig(dbPath))
	if err == nil {
		_ = s.Close()
		t.Fatal("Open succeeded with symlinked WAL file")
	}
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("Open symlinked WAL error = %v, want ErrInvalidConfig", err)
	}
	if got := fileSHA256(t, target); got != targetHashBefore {
		t.Fatal("refused Open modified the symlink target")
	}
	if got := fileSHA256(t, dbPath); got != dbHashBefore {
		t.Fatal("refused Open modified the database file")
	}
}

func TestT048InitCleanupDoesNotDeleteOtherActiveInitTemp(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	aPath := filepath.Join(dir, "a.db")
	bPath := filepath.Join(dir, "b.db")

	aReached := make(chan struct{})
	releaseA := make(chan struct{})
	var aErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		aErr = initStore(ctx, initCfg(aPath), func(string) {
			close(aReached)
			<-releaseA
		})
	}()

	select {
	case <-aReached:
	case <-time.After(15 * time.Second):
		t.Fatal("Init A did not reach temporary-database stage")
	}

	// B initializes a different datastore in the same directory while A's
	// initialized temporary database is still unpublished. B's stale-temp
	// cleanup must not delete A's active temp file.
	bErr := Init(ctx, initCfg(bPath))
	close(releaseA)
	wg.Wait()

	if bErr != nil {
		t.Fatalf("concurrent Init B: %v", bErr)
	}
	if aErr != nil {
		t.Fatalf("concurrent Init A failed after B cleanup ran (active temp was deleted?): %v", aErr)
	}
	for _, name := range []string{"a.db", "b.db"} {
		p := filepath.Join(dir, name)
		s, err := Open(ctx, initCfg(p))
		if err != nil {
			t.Fatalf("Open initialized %s: %v", name, err)
		}
		if err := s.Close(); err != nil {
			t.Fatalf("Close %s: %v", name, err)
		}
	}
}

func TestT048InitCleanupSkipsOtherTokenizedTemp(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	otherToken := strings.Repeat("0", 32)
	otherNames := []string{
		".1api-init-" + otherToken + "-other.tmp",
		".1api-init-" + otherToken + "-other.tmp-wal",
		".1api-init-" + otherToken + "-other.tmp-shm",
	}
	for _, name := range otherNames {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("active-other-init-temp"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, "1api.db")
	if err := Init(ctx, initCfg(path)); err != nil {
		t.Fatalf("Init: %v", err)
	}
	for _, name := range otherNames {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("Init deleted another datastore target's tokenized temp %s: %v", name, err)
		}
	}
	if bad := listTempOrSidecarFiles(t, dir); len(bad) == 0 {
		// The three planted files are expected to remain; this guards the
		// test itself against accidentally expecting an empty directory.
		t.Fatal("planted other-target temp files unexpectedly absent")
	}
}

func TestT048DocsHonestStaleTailAndErrorComment(t *testing.T) {
	root := storeModuleRoot(t)
	docBytes, err := os.ReadFile(filepath.Join(root, "docs", "STORE.md"))
	if err != nil {
		t.Fatalf("read docs/STORE.md: %v", err)
	}
	doc := string(docBytes)
	if strings.Contains(doc, "deliberately prevents a tampered active commit frame") {
		t.Error("docs/STORE.md still overclaims the stale-tail rule as preventing a tampered active commit frame")
	}
	lowerDoc := strings.ToLower(doc)
	for _, want := range []string{"not tamper-evidence", "crafted"} {
		if !strings.Contains(lowerDoc, want) {
			t.Errorf("docs/STORE.md is missing honest stale-tail wording %q", want)
		}
	}

	errBytes, err := os.ReadFile(filepath.Join(root, "internal", "store", "errors.go"))
	if err != nil {
		t.Fatalf("read errors.go: %v", err)
	}
	errSrc := string(errBytes)
	if strings.Contains(errSrc, "they may contain filesystem paths and SQLite") {
		t.Error("errors.go header comment contradicts the safe-error documentation")
	}
	if !strings.Contains(errSrc, "do not embed filesystem paths") {
		t.Error("errors.go header comment does not state the static fail-closed error contract")
	}
}
