package store

// follow-up tests for WAL trailing-frame semantics:
//   - corrupt trailing frame (salt + data/checksum) must fail closed instead of
//     being mistaken for a stale previous-generation tail and dropping a
//     committed transaction;
//   - a torn trailing frame (crash/torn-write tail) fails closed;
//   - a legitimate multi-generation WAL (active frames after checkpoint/WAL
//     reset plus a coherent stale tail) still opens;
//   - an unverifiable single-frame stale tail is rejected fail-closed.

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func walTailSeedTwoTxSnapshot(t *testing.T, sourceDir, snapshotDir string) (dbPath, walPath string, pageSize int) {
	t.Helper()
	ctx := context.Background()
	srcPath := filepath.Join(sourceDir, "source.db")
	cfg := Config{Path: srcPath, BusyTimeout: time.Second}
	if err := Init(ctx, cfg); err != nil {
		t.Fatalf("seed Init: %v", err)
	}
	s, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("seed Open: %v", err)
	}
	if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "CREATE TABLE fault_tx(id INTEGER PRIMARY KEY, value TEXT NOT NULL)"); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO fault_tx(id, value) VALUES (1, 'first')")
		return err
	}); err != nil {
		_ = s.Close()
		t.Fatalf("seed tx1: %v", err)
	}
	if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO fault_tx(id, value) VALUES (2, 'second')")
		return err
	}); err != nil {
		_ = s.Close()
		t.Fatalf("seed tx2: %v", err)
	}
	if err := os.MkdirAll(snapshotDir, 0o700); err != nil {
		_ = s.Close()
		t.Fatal(err)
	}
	for _, suffix := range []string{"", "-wal"} {
		data, err := os.ReadFile(srcPath + suffix)
		if err != nil {
			_ = s.Close()
			t.Fatalf("read source%s: %v", suffix, err)
		}
		if suffix == "-wal" && len(data) == 0 {
			_ = s.Close()
			t.Fatal("source WAL empty")
		}
		if err := os.WriteFile(filepath.Join(snapshotDir, "source.db"+suffix), data, 0o600); err != nil {
			_ = s.Close()
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatalf("seed Close: %v", err)
	}
	dbPath = filepath.Join(snapshotDir, "source.db")
	walPath = dbPath + "-wal"
	pageSize = walTailPageSize(t, dbPath)
	return dbPath, walPath, pageSize
}

func walTailPageSize(t *testing.T, dbPath string) int {
	t.Helper()
	header, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("read db header: %v", err)
	}
	if len(header) < 100 {
		t.Fatalf("db header too short: %d", len(header))
	}
	ps := int(header[16])<<8 | int(header[17])
	if ps == 1 {
		ps = 65536
	}
	return ps
}

func walTailCopySnapshot(t *testing.T, snapDir, dstDir string) string {
	t.Helper()
	if err := os.MkdirAll(dstDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"source.db", "source.db-wal"} {
		data, err := os.ReadFile(filepath.Join(snapDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dstDir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dstDir, "source.db")
}

func behave32(b []byte, off int) uint32 { return binary.BigEndian.Uint32(b[off : off+4]) }

func TestStoreOpenCorruptTrailingFrameSaltAndDataFailsClosed(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	snapDir := filepath.Join(dir, "snap")
	_, walPath, pageSize := walTailSeedTwoTxSnapshot(t, dir, snapDir)
	frameSize := pageSize + 24
	walBytes, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(walBytes) <= 32+frameSize {
		t.Fatalf("fixture WAL too small (%d)", len(walBytes))
	}
	if (len(walBytes)-32)%frameSize != 0 {
		t.Fatalf("fixture WAL not frame-aligned: %d", len(walBytes))
	}
	nFrames := (len(walBytes) - 32) / frameSize
	lastOff := 32 + (nFrames-1)*frameSize
	if dbSize := behave32(walBytes, lastOff+4); dbSize == 0 {
		t.Fatalf("fixture last frame is not a commit frame (nFrames=%d)", nFrames)
	}

	// Exact snapshot baseline opens with both committed rows.
	baseline := walTailCopySnapshot(t, snapDir, filepath.Join(dir, "baseline"))
	bs, err := Open(ctx, faultTestConfig(baseline))
	if err != nil {
		t.Fatalf("Open baseline snapshot: %v", err)
	}
	if got := queryInt(t, bs, "SELECT count(*) FROM fault_tx"); got != 2 {
		_ = bs.Close()
		t.Fatalf("baseline row count = %d, want 2", got)
	}
	if err := bs.Close(); err != nil {
		t.Fatalf("Close baseline: %v", err)
	}

	// Corrupt the last frame's salt AND one page-data byte: neither salt nor
	// checksum matches the active chain. Open must not treat this as a benign
	// stale tail and silently drop the committed second transaction.
	corruptDir := filepath.Join(dir, "corrupt")
	if err := os.MkdirAll(corruptDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"source.db", "source.db-wal"} {
		data, err := os.ReadFile(filepath.Join(snapDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(corruptDir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	corruptPath := filepath.Join(corruptDir, "source.db")
	corruptWal := append([]byte(nil), walBytes...)
	corruptWal[lastOff+8] ^= 0xff     // frame salt-1 byte
	corruptWal[lastOff+24+10] ^= 0xff // page data byte (also breaks checksum)
	if err := os.WriteFile(corruptPath+"-wal", corruptWal, 0o600); err != nil {
		t.Fatal(err)
	}
	before := faultDirSnapshot(t, corruptDir)
	s, err := Open(ctx, faultTestConfig(corruptPath))
	if err == nil {
		rows := queryInt(t, s, "SELECT count(*) FROM fault_tx")
		_ = s.Close()
		t.Fatalf("Open succeeded on trailing-frame salt+data corruption; committed rows=%d want 2 (silent committed-transaction loss)", rows)
	}
	if !errors.Is(err, ErrStoreCorrupt) {
		t.Fatalf("Open corrupt trailing frame error = %v, want ErrStoreCorrupt", err)
	}
	faultAssertNoChanges(t, before, faultDirSnapshot(t, corruptDir))
}

func TestStoreOpenTornTrailingFrameCrashTailFailsClosed(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	snapDir := filepath.Join(dir, "snap")
	_, walPath, pageSize := walTailSeedTwoTxSnapshot(t, dir, snapDir)
	frameSize := pageSize + 24
	walBytes, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(walBytes) <= 32+frameSize {
		t.Fatalf("fixture WAL too small (%d)", len(walBytes))
	}
	// Simulate a torn write/crash tail: remove the last byte of the last frame.
	tornDir := filepath.Join(dir, "torn")
	if err := os.MkdirAll(tornDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"source.db", "source.db-wal"} {
		data, err := os.ReadFile(filepath.Join(snapDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tornDir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tornPath := filepath.Join(tornDir, "source.db")
	if err := os.Truncate(tornPath+"-wal", int64(len(walBytes)-1)); err != nil {
		t.Fatal(err)
	}
	s, err := Open(ctx, faultTestConfig(tornPath))
	if err == nil {
		_ = s.Close()
		t.Fatal("Open succeeded on torn trailing WAL frame; fail-closed refusal required (documented crash-tail consequence)")
	}
	if !errors.Is(err, ErrStoreCorrupt) {
		t.Fatalf("Open torn trailing frame error = %v, want ErrStoreCorrupt", err)
	}
}

// walTailSeedMultiGenerationSnapshot creates a real checkpoint/WAL-reset
// multi-generation WAL: 200 committed update transactions are checkpointed
// (PASSIVE), then a new transaction triggers a WAL reset and writes new active
// frames over the start of the old WAL, leaving a coherent stale-generation
// tail. Returns snapshot db/wal paths, page size, frame size, active count and
// stale count.
func walTailSeedMultiGenerationSnapshot(t *testing.T, root string) (dbPath, walPath string, pageSize, activeFrames, staleFrames int) {
	t.Helper()
	ctx := context.Background()
	srcDir := filepath.Join(root, "src")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	srcPath := filepath.Join(srcDir, "source.db")
	cfg := Config{Path: srcPath, BusyTimeout: 2 * time.Second}
	if err := Init(ctx, cfg); err != nil {
		t.Fatalf("Init: %v", err)
	}
	s, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "CREATE TABLE fault_gen(id INTEGER PRIMARY KEY, value TEXT NOT NULL)"); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO fault_gen(id, value) VALUES (1, 'initial')")
		return err
	}); err != nil {
		_ = s.Close()
		t.Fatalf("seed schema: %v", err)
	}
	for i := 0; i < 200; i++ {
		val := fmt.Sprintf("value-%03d", i)
		if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "UPDATE fault_gen SET value = ? WHERE id = 1", val)
			return err
		}); err != nil {
			_ = s.Close()
			t.Fatalf("seed update %d: %v", i, err)
		}
	}
	if _, err := s.db.ExecContext(ctx, "PRAGMA wal_checkpoint(PASSIVE)"); err != nil {
		_ = s.Close()
		t.Fatalf("PASSIVE checkpoint: %v", err)
	}
	// New write after checkpoint triggers WAL reset (new header salt; writes
	// active frames from frame 1 over the old WAL, leaving old tail frames).
	if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "UPDATE fault_gen SET value = 'post-reset-newest' WHERE id = 1")
		return err
	}); err != nil {
		_ = s.Close()
		t.Fatalf("post-reset write: %v", err)
	}
	snapDir := filepath.Join(root, "snap")
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		_ = s.Close()
		t.Fatal(err)
	}
	for _, suffix := range []string{"", "-wal"} {
		data, err := os.ReadFile(srcPath + suffix)
		if err != nil {
			_ = s.Close()
			t.Fatalf("read source%s: %v", suffix, err)
		}
		if err := os.WriteFile(filepath.Join(snapDir, "source.db"+suffix), data, 0o600); err != nil {
			_ = s.Close()
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close source: %v", err)
	}
	dbPath = filepath.Join(snapDir, "source.db")
	walPath = dbPath + "-wal"
	pageSize = walTailPageSize(t, dbPath)
	walBytes, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatal(err)
	}
	frameSize := pageSize + 24
	if len(walBytes) < 32 || (len(walBytes)-32)%frameSize != 0 || len(walBytes) == 32 {
		t.Fatalf("multi-generation WAL not frame-aligned: len=%d pageSize=%d", len(walBytes), pageSize)
	}
	headerSalt1 := behave32(walBytes, 16)
	headerSalt2 := behave32(walBytes, 20)
	nFrames := (len(walBytes) - 32) / frameSize
	for i := 0; i < nFrames; i++ {
		off := 32 + i*frameSize
		if behave32(walBytes, off+8) == headerSalt1 && behave32(walBytes, off+12) == headerSalt2 {
			activeFrames++
		} else {
			staleFrames++
		}
	}
	if activeFrames == 0 || staleFrames < 2 {
		t.Fatalf("multi-generation fixture active=%d stale=%d (want active>0 stale>=2)", activeFrames, staleFrames)
	}
	return dbPath, walPath, pageSize, activeFrames, staleFrames
}

func TestStoreOpenMultiGenerationStaleTailAccepted(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath, _, _, active, stale := walTailSeedMultiGenerationSnapshot(t, dir)
	s, err := Open(ctx, faultTestConfig(dbPath))
	if err != nil {
		t.Fatalf("Open legitimate multi-generation WAL (active=%d stale=%d): %v", active, stale, err)
	}
	defer func() { _ = s.Close() }()
	if got := queryString(t, s, "SELECT value FROM fault_gen WHERE id = 1"); got != "post-reset-newest" {
		t.Fatalf("multi-generation value = %q, want post-reset-newest", got)
	}
	if got := queryString(t, s, "PRAGMA integrity_check"); got != "ok" {
		t.Fatalf("integrity_check = %q, want ok", got)
	}
}

func TestStoreOpenSingleUnverifiableStaleTailFailsClosed(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath, walPath, pageSize, active, _ := walTailSeedMultiGenerationSnapshot(t, dir)
	if active < 1 || active > 10 {
		t.Fatalf("unexpected active frame count %d in fixture", active)
	}
	frameSize := pageSize + 24
	walBytes, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatal(err)
	}
	// Keep all active frames plus exactly one stale frame: the leading stale
	// frame's checksum cannot be verified without the old header, so a
	// single-frame stale tail is rejected fail-closed (documented trade-off).
	keepBytes := int64(32 + (active+1)*frameSize)
	if keepBytes > int64(len(walBytes)) {
		t.Fatalf("fixture too small for active+1 frames: keep=%d len=%d", keepBytes, len(walBytes))
	}
	sub := filepath.Join(dir, "single-stale")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	dbBytes, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "source.db"), dbBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "source.db-wal"), walBytes[:keepBytes], 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(ctx, faultTestConfig(filepath.Join(sub, "source.db")))
	if err == nil {
		_ = s.Close()
		t.Fatal("Open accepted a single unverifiable stale trailing WAL frame; fail-closed refusal required")
	}
	if !errors.Is(err, ErrStoreCorrupt) {
		t.Fatalf("Open single stale tail error = %v, want ErrStoreCorrupt", err)
	}
}
