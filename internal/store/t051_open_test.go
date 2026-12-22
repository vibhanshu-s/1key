package store

import (
	"bytes"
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

func TestT051PayloadBitFlipBaselineUndetected(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	_, path := t051SeedStore(t, dir, "1api.db", 3)
	if _, err := os.Stat(t051ManifestPath(path)); err != nil {
		t.Fatalf("expected Init/Close manifest present: %v", err)
	}
	original := fmt.Sprintf("%s%03d-%s", t051MarkerPrefix, 1, bytes.Repeat([]byte("Q"), 200))
	pos := t051FlipPayloadMarker(t, path, 1)
	t.Logf("T051-01 baseline: flipped payload bit at offset %d in %s", pos, filepath.Base(path))

	db := t051OpenRawImmutable(t, path)
	var quick, integrity string
	if err := db.QueryRowContext(ctx, "PRAGMA quick_check").Scan(&quick); err != nil {
		t.Fatalf("PRAGMA quick_check on flipped payload: %v", err)
	}
	if err := db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&integrity); err != nil {
		t.Fatalf("PRAGMA integrity_check on flipped payload: %v", err)
	}
	if quick != "ok" || integrity != "ok" {
		t.Fatalf("baseline expected payload flip to pass quick_check/integrity_check: quick=%q integrity=%q", quick, integrity)
	}
	var altered string
	if err := db.QueryRowContext(ctx, "SELECT value FROM t051_data WHERE id = 1").Scan(&altered); err != nil {
		t.Fatalf("read flipped row: %v", err)
	}
	if altered == original {
		t.Fatal("row value unchanged after payload bit flip; test vector did not target payload")
	}
	if !stringsHasPrefix(altered, t051MarkerPrefix+"001-") {
		t.Fatalf("unexpected altered value prefix: %q", altered[:min(len(altered), 40)])
	}

	// Probe PRAGMA cell_size_check: expected structural-only, not a payload
	// checksum. Record behavior honestly.
	var csc int
	cscErr := db.QueryRowContext(ctx, "PRAGMA cell_size_check").Scan(&csc)
	t.Logf("T051-01 PRAGMA cell_size_check probe: value=%d err=%v", csc, cscErr)
	if cscErr == nil {
		if _, err := db.ExecContext(ctx, "PRAGMA cell_size_check = ON"); err == nil {
			var q2, i2 string
			_ = db.QueryRowContext(ctx, "PRAGMA quick_check").Scan(&q2)
			_ = db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&i2)
			t.Logf("T051-01 after cell_size_check=ON: quick_check=%q integrity_check=%q", q2, i2)
			if q2 != "ok" || i2 != "ok" {
				t.Fatalf("unexpected: cell_size_check changed baseline payload flip result: quick=%q integrity=%q", q2, i2)
			}
		}
	}
	t.Log("T051-01 documented residual: SQLite structural checks do not detect this payload bit flip; only the T051 manifest can (when present/no WAL).")
}

func stringsHasPrefix(s, prefix string) bool {
	return len(s) >= len(prefix) && s[:len(prefix)] == prefix
}

func TestT051OpenDetectsPayloadBitFlip(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg, path := t051SeedStore(t, dir, "1api.db", 3)
	t051FlipPayloadMarker(t, path, 1)
	dbBefore := mustReadFile(t, path)
	manBefore := mustReadFile(t, t051ManifestPath(path))
	before := faultDirSnapshot(t, dir)

	s, err := Open(ctx, cfg)
	if err == nil {
		_ = s.Close()
		t.Fatal("Open succeeded after payload bit flip")
	}
	if !errors.Is(err, ErrStoreCorrupt) || !errors.Is(err, ErrStoreIntegrityMismatch) {
		t.Fatalf("Open error = %v, want ErrStoreIntegrityMismatch wrapping ErrStoreCorrupt", err)
	}
	t051AssertSafeError(t, err, dir)
	faultAssertNoChanges(t, before, faultDirSnapshot(t, dir))
	if !bytes.Equal(dbBefore, mustReadFile(t, path)) {
		t.Fatal("refused Open modified DB file")
	}
	if !bytes.Equal(manBefore, mustReadFile(t, t051ManifestPath(path))) {
		t.Fatal("refused Open modified manifest file")
	}
	t051AssertNoWALSidecars(t, path)
}

// t051AnywhereFixture creates a DB with payload rows, overflow blob pages,
// freelist free pages and page slack, then closes it cleanly.
func t051AnywhereFixture(t *testing.T, dir string) (Config, string) {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(dir, "1api.db")
	cfg := Config{Path: path, BusyTimeout: time.Second}
	if err := Init(ctx, cfg); err != nil {
		t.Fatalf("Init anywhere fixture: %v", err)
	}
	s, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open anywhere fixture: %v", err)
	}
	if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `CREATE TABLE t051_data(id INTEGER PRIMARY KEY, value TEXT NOT NULL, blob BLOB NOT NULL)`); err != nil {
			return err
		}
		for i := 1; i <= 12; i++ {
			val := fmt.Sprintf("%s%03d-%s", t051MarkerPrefix, i, bytes.Repeat([]byte("Q"), 200))
			blob := bytes.Repeat([]byte{byte(i)}, 500)
			if _, err := tx.ExecContext(ctx, "INSERT INTO t051_data(id, value, blob) VALUES (?, ?, ?)", i, string(val), blob); err != nil {
				return err
			}
		}
		big := bytes.Repeat([]byte{0xA5, 0x5A}, 4000)
		if _, err := tx.ExecContext(ctx, "INSERT INTO t051_data(id, value, blob) VALUES (?, ?, ?)", 50, "overflow-row", big); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `CREATE TABLE t051_free(id INTEGER PRIMARY KEY, data BLOB NOT NULL)`); err != nil {
			return err
		}
		for i := 1; i <= 40; i++ {
			if _, err := tx.ExecContext(ctx, "INSERT INTO t051_free(id, data) VALUES (?, ?)", i, bytes.Repeat([]byte{0x33}, 1000)); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, "DROP TABLE t051_free")
		return err
	}); err != nil {
		_ = s.Close()
		t.Fatalf("seed anywhere fixture: %v", err)
	}
	if n := queryInt(t, s, "PRAGMA freelist_count"); n <= 0 {
		_ = s.Close()
		t.Fatalf("fixture has no freelist pages (count=%d)", n)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close anywhere fixture: %v", err)
	}
	return cfg, path
}

func TestT051DetectsBitFlipsAnywhere(t *testing.T) {
	ctx := context.Background()
	baseDir := t.TempDir()
	_, basePath := t051AnywhereFixture(t, baseDir)
	origDB, err := os.ReadFile(basePath)
	if err != nil {
		t.Fatalf("read fixture db: %v", err)
	}
	origManifest, err := os.ReadFile(t051ManifestPath(basePath))
	if err != nil {
		t.Fatalf("read fixture manifest: %v", err)
	}
	pageSize, _ := t051PageSizeFromDB(t, basePath)
	pageCount := len(origDB) / pageSize

	// Locate B-tree page containing row marker; verify it is a table leaf.
	marker := []byte(t051MarkerPrefix + "001-")
	markerIdx := bytes.Index(origDB, marker)
	if markerIdx < 0 {
		t.Fatal("fixture marker not found")
	}
	btreePage := markerIdx/pageSize + 1
	btreePageStart := (btreePage - 1) * pageSize
	if origDB[btreePageStart] != 0x0d && origDB[btreePageStart] != 0x05 {
		t.Fatalf("expected b-tree leaf page %d, type=0x%02x", btreePage, origDB[btreePageStart])
	}
	// Overflow pattern offset.
	overflowPattern := bytes.Repeat([]byte{0xA5, 0x5A}, 8)
	overflowIdx := bytes.Index(origDB, overflowPattern)
	if overflowIdx < 0 {
		t.Fatal("fixture overflow blob not found")
	}
	// Freelist trunk page from the SQLite header.
	trunk := binary.BigEndian.Uint32(origDB[32:36])
	if trunk == 0 || int(trunk) > pageCount {
		t.Fatalf("unexpected freelist trunk page %d (pageCount=%d)", trunk, pageCount)
	}
	freeOffset := (int(trunk)-1)*pageSize + pageSize/2

	meta := t051ReadManifest(t, t051ManifestPath(basePath))

	type flipCase struct {
		name         string
		offset       int
		wantMismatch bool // false where T046 catches the change first
	}
	cases := []flipCase{
		{"db header reserved byte", 72, false},
		{"btree page header", btreePageStart, true},
		{"cell pointer area", btreePageStart + 8, true},
		{"overflow page payload", overflowIdx + 20, true},
		{"freelist free page", freeOffset, true},
		{"unused eof page slack", len(origDB) - 1, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := append([]byte(nil), origDB...)
			if tc.offset < 0 || tc.offset >= len(data) {
				t.Fatalf("offset %d out of range %d", tc.offset, len(data))
			}
			data[tc.offset] ^= 0x01
			dir := filepath.Join(t.TempDir(), "flip")
			t051CopyFiles(t, dir, map[string][]byte{
				"1api.db":                   data,
				"1api.db-integrity.v1.json": origManifest,
			})
			dbPath := filepath.Join(dir, "1api.db")
			before := faultDirSnapshot(t, dir)
			s, err := Open(ctx, Config{Path: dbPath, BusyTimeout: time.Second})
			if err == nil {
				_ = s.Close()
				t.Fatalf("Open succeeded after %s bit flip", tc.name)
			}
			if !errors.Is(err, ErrStoreCorrupt) {
				t.Fatalf("Open %s error = %v, want ErrStoreCorrupt", tc.name, err)
			}
			if tc.wantMismatch && !errors.Is(err, ErrStoreIntegrityMismatch) {
				t.Fatalf("Open %s error = %v, want ErrStoreIntegrityMismatch", tc.name, err)
			}
			t051AssertSafeError(t, err, dir)
			faultAssertNoChanges(t, before, faultDirSnapshot(t, dir))
			t051AssertNoWALSidecars(t, dbPath)
		})
	}

	t.Run("manifest digest field flip", func(t *testing.T) {
		m := meta
		m.Digest[0] ^= 0x80
		dir := filepath.Join(t.TempDir(), "digest")
		t051CopyFiles(t, dir, map[string][]byte{
			"1api.db":                   origDB,
			"1api.db-integrity.v1.json": t051EncodeManifest(m),
		})
		dbPath := filepath.Join(dir, "1api.db")
		before := faultDirSnapshot(t, dir)
		s, err := Open(ctx, Config{Path: dbPath, BusyTimeout: time.Second})
		if err == nil {
			_ = s.Close()
			t.Fatal("Open succeeded with flipped manifest digest")
		}
		if !errors.Is(err, ErrStoreIntegrityMismatch) || !errors.Is(err, ErrStoreCorrupt) {
			t.Fatalf("manifest digest flip error = %v, want mismatch wrapping corrupt", err)
		}
		faultAssertNoChanges(t, before, faultDirSnapshot(t, dir))
	})

	t.Run("manifest metadata mismatch", func(t *testing.T) {
		m := meta
		m.PageCount++
		m.DBSizeBytes = int64(m.PageSize) * m.PageCount
		dir := filepath.Join(t.TempDir(), "meta")
		t051CopyFiles(t, dir, map[string][]byte{
			"1api.db":                   origDB,
			"1api.db-integrity.v1.json": t051EncodeManifest(m),
		})
		dbPath := filepath.Join(dir, "1api.db")
		before := faultDirSnapshot(t, dir)
		s, err := Open(ctx, Config{Path: dbPath, BusyTimeout: time.Second})
		if err == nil {
			_ = s.Close()
			t.Fatal("Open succeeded with manifest metadata mismatch")
		}
		if !errors.Is(err, ErrStoreIntegrityMismatch) || !errors.Is(err, ErrStoreCorrupt) {
			t.Fatalf("manifest metadata mismatch error = %v, want mismatch wrapping corrupt", err)
		}
		faultAssertNoChanges(t, before, faultDirSnapshot(t, dir))
	})

	t.Run("structural flips still caught by T046 without manifest", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			offset int
		}{
			{"header", 72},
			{"btree header", btreePageStart},
		} {
			t.Run(tc.name, func(t *testing.T) {
				data := append([]byte(nil), origDB...)
				data[tc.offset] ^= 0x01
				dir := filepath.Join(t.TempDir(), "nomani")
				t051CopyFiles(t, dir, map[string][]byte{"1api.db": data})
				dbPath := filepath.Join(dir, "1api.db")
				s, err := Open(ctx, Config{Path: dbPath, BusyTimeout: time.Second})
				if err == nil {
					_ = s.Close()
					t.Fatalf("Open succeeded after structural flip %s without manifest", tc.name)
				}
				if !errors.Is(err, ErrStoreCorrupt) {
					t.Fatalf("Open structural flip %s error = %v, want ErrStoreCorrupt", tc.name, err)
				}
			})
		}
	})

	t.Run("wrong db file size fails closed", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "wrongsize")
		t051CopyFiles(t, dir, map[string][]byte{
			"1api.db":                   append(append([]byte{}, origDB...), 0x00),
			"1api.db-integrity.v1.json": origManifest,
		})
		dbPath := filepath.Join(dir, "1api.db")
		before := faultDirSnapshot(t, dir)
		s, err := Open(ctx, Config{Path: dbPath, BusyTimeout: time.Second})
		if err == nil {
			_ = s.Close()
			t.Fatal("Open succeeded with non-page-aligned db size")
		}
		if !errors.Is(err, ErrStoreCorrupt) {
			t.Fatalf("wrong file size error = %v, want ErrStoreCorrupt", err)
		}
		faultAssertNoChanges(t, before, faultDirSnapshot(t, dir))
	})
}

func TestT051CleanLifecycleManifestUpdate(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg, path := t051SeedStore(t, dir, "1api.db", 10)
	manifestPath := t051ManifestPath(path)

	m0bytes := mustReadFile(t, manifestPath)
	if len(m0bytes) > integrityManifestMaxBytes {
		t.Fatalf("manifest size %d exceeds bound %d", len(m0bytes), integrityManifestMaxBytes)
	}
	m0 := t051ReadManifest(t, manifestPath)
	ps0, pc0 := t051PageSizeFromDB(t, path)
	if m0.FormatVersion != 1 || m0.Algorithm != "sha256" || m0.PageSize != ps0 || m0.PageCount != pc0 {
		t.Fatalf("Init manifest = %+v, want page=%d count=%d", m0, ps0, pc0)
	}
	want0 := t051ExpectedDigest(t, path, ps0, pc0, int64(len(mustReadFile(t, path))))
	if m0.Digest != want0 {
		t.Fatalf("Init manifest digest mismatch")
	}
	dbHash0 := fileSHA256(t, path)

	// Open -> Verified, read-only cycle leaves DB and manifest unchanged.
	s, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	st := s.IntegrityManifestStatus()
	if st.State != IntegrityManifestVerified || st.FormatVersion != 1 || st.Algorithm != "sha256" ||
		st.DBPageSize != ps0 || st.DBPageCount != pc0 || st.DBSizeBytes != m0.DBSizeBytes {
		t.Fatalf("status after Init = %+v", st)
	}
	if err := s.IntegrityCheck(ctx); err != nil {
		_ = s.Close()
		t.Fatalf("IntegrityCheck: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close read-only: %v", err)
	}
	if got := fileSHA256(t, path); got != dbHash0 {
		t.Fatal("read-only Open/Close modified DB bytes")
	}
	if !bytes.Equal(m0bytes, mustReadFile(t, manifestPath)) {
		t.Fatal("read-only Open/Close changed canonical manifest bytes")
	}

	// Write cycle refreshes manifest; old manifest no longer accepted.
	s2, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open cycle 2: %v", err)
	}
	if err := s2.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "UPDATE t051_data SET value = ? WHERE id = 1", "updated-value")
		if err != nil {
			return err
		}
		for i := 11; i <= 20; i++ {
			if _, err := tx.ExecContext(ctx, "INSERT INTO t051_data(id, value, blob) VALUES (?, ?, ?)", i, fmt.Sprintf("%s%03d-%s", t051MarkerPrefix, i, bytes.Repeat([]byte("Z"), 200)), bytes.Repeat([]byte{0x7E}, 900)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		_ = s2.Close()
		t.Fatalf("WriteTx: %v", err)
	}
	if err := s2.Close(); err != nil {
		t.Fatalf("Close after write: %v", err)
	}
	m1bytes := mustReadFile(t, manifestPath)
	if bytes.Equal(m0bytes, m1bytes) {
		t.Fatal("manifest unchanged after committed write and clean close")
	}
	if got := fileSHA256(t, path); got == dbHash0 {
		t.Fatal("DB hash unchanged after committed write and clean close")
	}
	m1 := t051ReadManifest(t, manifestPath)
	ps1, pc1 := t051PageSizeFromDB(t, path)
	want1 := t051ExpectedDigest(t, path, ps1, pc1, int64(len(mustReadFile(t, path))))
	if m1.PageSize != ps1 || m1.PageCount != pc1 || m1.Digest != want1 {
		t.Fatalf("refreshed manifest mismatch")
	}
	s3, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open cycle 3: %v", err)
	}
	if got := s3.IntegrityManifestStatus().State; got != IntegrityManifestVerified {
		_ = s3.Close()
		t.Fatalf("state cycle 3 = %s, want verified", got)
	}
	if err := s3.Close(); err != nil {
		t.Fatalf("Close cycle 3: %v", err)
	}

	// Copy new DB with old manifest (digest no longer accepted).
	oldDir := filepath.Join(t.TempDir(), "oldmanifest")
	t051CopyFiles(t, oldDir, map[string][]byte{
		"1api.db":                   mustReadFile(t, path),
		"1api.db-integrity.v1.json": m0bytes,
	})
	oldPath := filepath.Join(oldDir, "1api.db")
	s4, err := Open(ctx, Config{Path: oldPath, BusyTimeout: time.Second})
	if err == nil {
		_ = s4.Close()
		t.Fatal("Open accepted new DB with old manifest digest")
	}
	if !errors.Is(err, ErrStoreIntegrityMismatch) || !errors.Is(err, ErrStoreCorrupt) {
		t.Fatalf("old manifest mismatch error = %v, want mismatch wrapping corrupt", err)
	}

	// Multiple write/close/reopen cycles remain verified.
	for i := 0; i < 3; i++ {
		si, err := Open(ctx, cfg)
		if err != nil {
			t.Fatalf("Open loop %d: %v", i, err)
		}
		if err := si.WriteTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "INSERT INTO t051_data(id, value, blob) VALUES (?, ?, ?)", 100+i, fmt.Sprintf("loop-%d", i), []byte("blob"))
			return err
		}); err != nil {
			_ = si.Close()
			t.Fatalf("WriteTx loop %d: %v", i, err)
		}
		if err := si.Close(); err != nil {
			t.Fatalf("Close loop %d: %v", i, err)
		}
		sNext, err := Open(ctx, cfg)
		if err != nil {
			t.Fatalf("reopen loop %d: %v", i, err)
		}
		if got := sNext.IntegrityManifestStatus().State; got != IntegrityManifestVerified {
			_ = sNext.Close()
			t.Fatalf("loop %d state = %s, want verified", i, got)
		}
		if err := sNext.Close(); err != nil {
			t.Fatalf("close loop %d reopened: %v", i, err)
		}
	}
}
