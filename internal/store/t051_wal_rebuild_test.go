package store

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestT051HelperProcess is invoked as a subprocess by the WAL skip test.
func TestT051HelperProcess(t *testing.T) {
	mode := os.Getenv("STORE_T051_HELPER")
	if mode == "" {
		return
	}
	path := os.Getenv("STORE_T051_PATH")
	ctx := context.Background()
	s, err := Open(ctx, Config{Path: path, BusyTimeout: time.Second})
	if err != nil {
		fmt.Printf("T051_HELPER_OPEN_ERROR: %v\n", err)
		os.Exit(3)
	}
	for i, v := range []struct {
		id    int
		value string
	}{{2, "two"}, {3, "three"}} {
		if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "INSERT INTO t051_wal(id, value) VALUES (?, ?)", v.id, v.value)
			return err
		}); err != nil {
			fmt.Printf("T051_HELPER_WRITE_ERROR[%d]: %v\n", i, err)
			os.Exit(4)
		}
	}
	// PASSIVE checkpoint copies frames into the main DB while keeping the WAL
	// non-empty, so the pre-existing manifest becomes stale relative to main DB
	// bytes and manifest verification MUST be skipped on WAL boot.
	if _, err := s.db.ExecContext(ctx, "PRAGMA wal_checkpoint(PASSIVE)"); err != nil {
		fmt.Printf("T051_HELPER_CHECKPOINT_ERROR: %v\n", err)
		os.Exit(5)
	}
	fmt.Println("T051_WAL_READY")
	time.Sleep(30 * time.Second)
	os.Exit(0)
}

func TestT051WALBootSkipsManifestAndT046StillApplies(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "1api.db")
	cfg := Config{Path: path, BusyTimeout: time.Second}
	if err := Init(ctx, cfg); err != nil {
		t.Fatalf("Init: %v", err)
	}
	s, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open seed: %v", err)
	}
	if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "CREATE TABLE t051_wal(id INTEGER PRIMARY KEY, value TEXT NOT NULL)"); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO t051_wal(id, value) VALUES (1, 'one')")
		return err
	}); err != nil {
		_ = s.Close()
		t.Fatalf("seed write: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("seed close: %v", err)
	}
	manifestBefore := mustReadFile(t, t051ManifestPath(path))
	dbHashBefore := fileSHA256(t, path)

	cmd := exec.Command(os.Args[0], "-test.run=^TestT051HelperProcess$")
	cmd.Env = append(os.Environ(),
		"STORE_T051_HELPER=commit-and-hold",
		"STORE_T051_PATH="+path,
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}
	lineCh := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(stdout).ReadString('\n')
		lineCh <- strings.TrimSpace(line)
	}()
	select {
	case line := <-lineCh:
		if line != "T051_WAL_READY" {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("helper readiness = %q, want T051_WAL_READY", line)
		}
	case <-time.After(15 * time.Second):
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatal("timed out waiting for helper WAL readiness")
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("kill helper: %v", err)
	}
	_ = cmd.Wait()

	walInfo, err := os.Stat(path + "-wal")
	if err != nil || walInfo.Size() == 0 {
		t.Fatalf("expected non-empty WAL after killed helper: info=%v err=%v", walInfo, err)
	}
	if !bytes.Equal(manifestBefore, mustReadFile(t, t051ManifestPath(path))) {
		t.Fatal("manifest changed before kill (unexpected)")
	}
	if fileSHA256(t, path) == dbHashBefore {
		t.Fatal("expected PASSIVE checkpoint to change main DB bytes while WAL remains; stale-manifest station not exercised")
	}

	// Snapshot the exact killed state for WAL corruption variants.
	snapDir := filepath.Join(t.TempDir(), "killed")
	t051CopyFiles(t, snapDir, map[string][]byte{
		"1api.db":                   mustReadFile(t, path),
		"1api.db-wal":               mustReadFile(t, path+"-wal"),
		"1api.db-integrity.v1.json": manifestBefore,
	})

	// Valid non-empty WAL: manifest skipped, validates WAL, data recovered.
	s2, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open valid WAL with stale manifest: %v", err)
	}
	st := s2.IntegrityManifestStatus()
	if st.State != IntegrityManifestSkippedWAL {
		_ = s2.Close()
		t.Fatalf("state with valid WAL = %s, want skipped_wal", st.State)
	}
	if st.FormatVersion != 0 || st.Algorithm != "" {
		_ = s2.Close()
		t.Fatalf("skipped_wal status unexpectedly claims parsed manifest: %+v", st)
	}
	if got := queryInt(t, s2, "SELECT count(*) FROM t051_wal"); got != 3 {
		_ = s2.Close()
		t.Fatalf("row count after WAL recovery = %d, want 3", got)
	}
	if err := s2.Close(); err != nil {
		t.Fatalf("Close after WAL recovery: %v", err)
	}
	if _, err := os.Stat(path + "-wal"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected WAL removed after clean close, err=%v", err)
	}
	mNew := t051ReadManifest(t, t051ManifestPath(path))
	ps, pc := t051PageSizeFromDB(t, path)
	want := t051ExpectedDigest(t, path, ps, pc, int64(len(mustReadFile(t, path))))
	if mNew.Digest != want {
		t.Fatal("manifest after clean close does not match recovered DB")
	}
	s3, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open after clean close: %v", err)
	}
	if got := s3.IntegrityManifestStatus().State; got != IntegrityManifestVerified {
		_ = s3.Close()
		t.Fatalf("state after clean close = %s, want verified", got)
	}
	if err := s3.Close(); err != nil {
		t.Fatalf("Close reopened: %v", err)
	}

	// Corrupt/torn/zero-length WAL must still fail closed with ErrStoreCorrupt
	// regardless of the manifest.
	pageSize, _ := t051PageSizeFromDB(t, filepath.Join(snapDir, "1api.db"))
	frameSize := walFrameHeaderSize + pageSize
	walBytes := mustReadFile(t, filepath.Join(snapDir, "1api.db-wal"))
	if _, err := os.Stat(filepath.Join(snapDir, "1api.db-wal")); err != nil {
		t.Fatal(err)
	}
	if len(walBytes) <= walHeaderSize+frameSize {
		t.Fatalf("killed WAL too small (%d) for variants", len(walBytes))
	}
	variants := []struct {
		name   string
		mutate func(t *testing.T, walPath string)
	}{
		{"corrupt header", func(t *testing.T, walPath string) {
			b := mustReadFile(t, walPath)
			copy(b, []byte("GARBAGE-WAL-HEADER-0123456789AB"))
			if err := os.WriteFile(walPath, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"truncated mid-frame", func(t *testing.T, walPath string) {
			if err := os.Truncate(walPath, int64(walHeaderSize+frameSize/2)); err != nil {
				t.Fatal(err)
			}
		}},
		{"zero-length wal", func(t *testing.T, walPath string) {
			if err := os.Truncate(walPath, 0); err != nil {
				t.Fatal(err)
			}
		}},
		{"corrupt active frame", func(t *testing.T, walPath string) {
			b := mustReadFile(t, walPath)
			b[walHeaderSize+walFrameHeaderSize+10] ^= 0xff
			if err := os.WriteFile(walPath, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tc := range variants {
		t.Run(tc.name, func(t *testing.T) {
			sub := filepath.Join(t.TempDir(), "walcase")
			t051CopyFiles(t, sub, map[string][]byte{
				"1api.db":                   mustReadFile(t, filepath.Join(snapDir, "1api.db")),
				"1api.db-wal":               walBytes,
				"1api.db-integrity.v1.json": manifestBefore,
			})
			dbPath := filepath.Join(sub, "1api.db")
			tc.mutate(t, dbPath+"-wal")
			before := faultDirSnapshot(t, sub)
			s, err := Open(ctx, Config{Path: dbPath, BusyTimeout: 200 * time.Millisecond})
			if err == nil {
				_ = s.Close()
				t.Fatalf("Open succeeded with %s WAL", tc.name)
			}
			if !errors.Is(err, ErrStoreCorrupt) {
				t.Fatalf("Open %s WAL error = %v, want ErrStoreCorrupt", tc.name, err)
			}
			t051AssertSafeError(t, err, sub)
			faultAssertNoChanges(t, before, faultDirSnapshot(t, sub))
		})
	}

	t.Run("malformed manifest skipped when valid WAL present", func(t *testing.T) {
		sub := filepath.Join(t.TempDir(), "badmanifest")
		t051CopyFiles(t, sub, map[string][]byte{
			"1api.db":                   mustReadFile(t, filepath.Join(snapDir, "1api.db")),
			"1api.db-wal":               walBytes,
			"1api.db-integrity.v1.json": []byte("not-json"),
		})
		dbPath := filepath.Join(sub, "1api.db")
		cfgSub := Config{Path: dbPath, BusyTimeout: time.Second}
		s, err := Open(ctx, cfgSub)
		if err != nil {
			t.Fatalf("Open valid WAL with malformed manifest should skip manifest: %v", err)
		}
		if got := s.IntegrityManifestStatus().State; got != IntegrityManifestSkippedWAL {
			_ = s.Close()
			t.Fatalf("state = %s, want skipped_wal", got)
		}
		if got := queryInt(t, s, "SELECT count(*) FROM t051_wal"); got != 3 {
			_ = s.Close()
			t.Fatalf("row count = %d, want 3", got)
		}
		if err := s.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		s2, err := Open(ctx, cfgSub)
		if err != nil {
			t.Fatalf("Open after close rewrote manifest: %v", err)
		}
		if got := s2.IntegrityManifestStatus().State; got != IntegrityManifestVerified {
			_ = s2.Close()
			t.Fatalf("state after clean close = %s, want verified", got)
		}
		_ = s2.Close()
	})

	t.Run("frame-boundary truncation residual documented", func(t *testing.T) {
		sub := filepath.Join(t.TempDir(), "frameboundary")
		t051CopyFiles(t, sub, map[string][]byte{
			"1api.db":                   mustReadFile(t, filepath.Join(snapDir, "1api.db")),
			"1api.db-wal":               walBytes,
			"1api.db-integrity.v1.json": manifestBefore,
		})
		dbPath := filepath.Join(sub, "1api.db")
		frames := (len(walBytes) - walHeaderSize) / frameSize
		var commitEnds []int
		for i := 0; i < frames; i++ {
			off := walHeaderSize + i*frameSize
			if binary.BigEndian.Uint32(walBytes[off+4:off+8]) != 0 {
				commitEnds = append(commitEnds, off+frameSize)
			}
		}
		if len(commitEnds) < 2 {
			t.Fatalf("fixture WAL has %d commit frames; need >=2", len(commitEnds))
		}
		keep := commitEnds[len(commitEnds)-2]
		if err := os.WriteFile(dbPath+"-wal", walBytes[:keep], 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := Open(ctx, Config{Path: dbPath, BusyTimeout: time.Second})
		if err != nil {
			t.Fatalf("frame-boundary truncated WAL unexpectedly refused: %v", err)
		}
		defer func() { _ = s.Close() }()
		if got := s.IntegrityManifestStatus().State; got != IntegrityManifestSkippedWAL {
			t.Fatalf("state = %s, want skipped_wal", got)
		}
		rows := queryInt(t, s, "SELECT count(*) FROM t051_wal")
		if rows >= 3 || rows < 1 {
			t.Fatalf("frame-boundary truncation row count = %d, want recovered prefix <3 (residual indistinguishable from crash tail)", rows)
		}
		t.Logf("T051-05 documented residual: frame-boundary WAL truncation opened with recovered prefix rows=%d; not detectable by manifest/T046", rows)
	})
}

func TestT051StaleManifestIsRefused(t *testing.T) {
	ctx := context.Background()

	t.Run("stale manifest from failed close write", func(t *testing.T) {
		dir := t.TempDir()
		cfg, _ := t051SeedStore(t, dir, "1api.db", 4)
		s, err := Open(ctx, cfg)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "INSERT INTO t051_data(id, value, blob) VALUES (50, 'new-after-init', ?)", []byte("blob"))
			return err
		}); err != nil {
			_ = s.Close()
			t.Fatalf("WriteTx: %v", err)
		}
		oldWriter := writeIntegrityManifest
		t.Cleanup(func() { writeIntegrityManifest = oldWriter })
		writeIntegrityManifest = func(string, integrityManifest) error {
			return errors.New("injected manifest write failure")
		}
		err = s.Close()
		writeIntegrityManifest = oldWriter
		if err == nil || !errors.Is(err, ErrStoreIO) {
			t.Fatalf("Close with manifest write failure = %v, want ErrStoreIO", err)
		}
		if strings.Contains(err.Error(), "injected") || strings.Contains(err.Error(), dir) {
			t.Fatalf("Close manifest error leaked detail/path: %v", err)
		}
		t051AssertSafeError(t, err, dir)
		// Close must not retain the process lock on manifest write failure.
		sOpen, openErr := Open(ctx, cfg)
		if openErr == nil {
			_ = sOpen.Close()
			t.Fatal("Open unexpectedly succeeded on stale manifest")
		}
		if !errors.Is(openErr, ErrStoreIntegrityMismatch) || !errors.Is(openErr, ErrStoreCorrupt) {
			t.Fatalf("Open stale manifest error = %v (must be mismatch, not locked)", openErr)
		}
		if errors.Is(openErr, ErrStoreLocked) {
			t.Fatalf("Close retained lock after manifest write failure: %v", openErr)
		}
	})
}
