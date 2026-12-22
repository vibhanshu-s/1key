package store

// shared test helpers for the unkeyed clean-shutdown integrity manifest.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const t051MarkerPrefix = "T051-PAYLOAD-MARKER-"

func t051ManifestPath(dbPath string) string {
	return dbPath + "-integrity.v1.json"
}

// t051RemoveManifest removes a stale manifest after an intentional raw SQLite
// mutation so legacy layer-focused tests exercise their own validation layer
// rather than the manifest layer (which is tested separately).
func t051RemoveManifest(t *testing.T, dbPath string) {
	t.Helper()
	if err := os.Remove(t051ManifestPath(dbPath)); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("remove manifest for test isolation: %v", err)
	}
}

// t051SeedStore initializes a store with a multi-page fixture table and closes
// it cleanly so the Init/Close manifest is present and valid.
func t051SeedStore(t *testing.T, dir, name string, rows int) (Config, string) {
	t.Helper()
	path := filepath.Join(dir, name)
	cfg := Config{Path: path, BusyTimeout: time.Second}
	if err := Init(context.Background(), cfg); err != nil {
		t.Fatalf("Init(%s): %v", name, err)
	}
	s, err := Open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Open(%s): %v", name, err)
	}
	if err := s.WriteTx(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(context.Background(), `CREATE TABLE t051_data(
			id INTEGER PRIMARY KEY,
			value TEXT NOT NULL,
			blob BLOB NOT NULL
		)`); err != nil {
			return err
		}
		for i := 1; i <= rows; i++ {
			val := fmt.Sprintf("%s%03d-%s", t051MarkerPrefix, i, strings.Repeat("Q", 200))
			blob := bytes.Repeat([]byte{byte(i)}, 700)
			if _, err := tx.ExecContext(context.Background(), "INSERT INTO t051_data(id, value, blob) VALUES (?, ?, ?)", i, val, blob); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		_ = s.Close()
		t.Fatalf("seed WriteTx(%s): %v", name, err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("seed Close(%s): %v", name, err)
	}
	return cfg, path
}

// t051FlipPayloadMarker flips one bit inside the TEXT payload of row in the
// main DB file. The byte is inside a TEXT cell value (length/structure
// unchanged) and has a unique marker anchor.
func t051FlipPayloadMarker(t *testing.T, dbPath string, row int) int {
	t.Helper()
	data, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("read db for payload flip: %v", err)
	}
	marker := []byte(fmt.Sprintf("%s%03d-", t051MarkerPrefix, row))
	idx := bytes.Index(data, marker)
	if idx < 0 {
		t.Fatalf("payload marker %q not found in db", marker)
	}
	if bytes.Index(data[idx+1:], marker) >= 0 {
		t.Fatalf("payload marker %q is not unique in db", marker)
	}
	pos := idx + len(marker) + 5
	if pos >= len(data) || data[pos] != 'Q' {
		t.Fatalf("unexpected payload byte at %d (len=%d); fixture not as expected", pos, len(data))
	}
	data[pos] ^= 0x01 // 'Q' (0x51) -> 'P' (0x50)
	if err := os.WriteFile(dbPath, data, 0o600); err != nil {
		t.Fatalf("write flipped db: %v", err)
	}
	return pos
}

func t051ReadManifest(t *testing.T, manifestPath string) integrityManifest {
	t.Helper()
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	m, err := parseIntegrityManifest(data)
	if err != nil {
		t.Fatalf("parse manifest: %v", err)
	}
	return m
}

// t051EncodeManifest is an independent canonical encoder used to build test
// vectors and mutations; it duplicates the pinned JSON field order only.
func t051EncodeManifest(m integrityManifest) []byte {
	return []byte(fmt.Sprintf(
		`{"format_version":%d,"algorithm":%q,"page_size":%d,"page_count":%d,"db_size_bytes":%d,"db_sha256":"%s"}`,
		m.FormatVersion, m.Algorithm, m.PageSize, m.PageCount, m.DBSizeBytes,
		hex.EncodeToString(m.Digest[:])))
}

// t051ExpectedDigest recomputes the pinned domain-separated digest from the
// raw DB file using only stdlib primitives, independent of manifest code.
func t051ExpectedDigest(t *testing.T, dbPath string, pageSize int, pageCount int64, size int64) [32]byte {
	t.Helper()
	data, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("read db for digest: %v", err)
	}
	if int64(len(data)) != size {
		t.Fatalf("db size %d != metadata size %d", len(data), size)
	}
	h := sha256.New()
	h.Write([]byte("1API-store-integrity-manifest-v1"))
	var meta [24]byte
	binary.LittleEndian.PutUint32(meta[0:4], uint32(1))
	binary.LittleEndian.PutUint32(meta[4:8], uint32(pageSize))
	binary.LittleEndian.PutUint64(meta[8:16], uint64(pageCount))
	binary.LittleEndian.PutUint64(meta[16:24], uint64(size))
	h.Write(meta[:])
	h.Write(data)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func t051PageSizeFromDB(t *testing.T, dbPath string) (int, int64) {
	t.Helper()
	data, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("read db header: %v", err)
	}
	if len(data) < sqliteHeaderSize {
		t.Fatalf("db too short for header: %d", len(data))
	}
	pageSize := int(binary.BigEndian.Uint16(data[16:18]))
	if pageSize == 1 {
		pageSize = maxSQLitePageSize
	}
	if pageSize < minSQLitePageSize || pageSize > maxSQLitePageSize || pageSize&(pageSize-1) != 0 {
		t.Fatalf("invalid fixture page size %d", pageSize)
	}
	if int64(len(data))%int64(pageSize) != 0 {
		t.Fatalf("fixture not page aligned: size=%d page=%d", len(data), pageSize)
	}
	return pageSize, int64(len(data)) / int64(pageSize)
}

func t051CopyFiles(t *testing.T, dstDir string, files map[string][]byte) {
	t.Helper()
	if err := os.MkdirAll(dstDir, 0o700); err != nil {
		t.Fatalf("mkdir copy dir: %v", err)
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dstDir, name), data, 0o600); err != nil {
			t.Fatalf("write copy %s: %v", name, err)
		}
	}
}

func t051CopyDBAndManifest(t *testing.T, srcDir, dstDir, dbName string) string {
	t.Helper()
	db, err := os.ReadFile(filepath.Join(srcDir, dbName))
	if err != nil {
		t.Fatalf("read source db: %v", err)
	}
	man, err := os.ReadFile(t051ManifestPath(filepath.Join(srcDir, dbName)))
	if err != nil {
		t.Fatalf("read source manifest: %v", err)
	}
	t051CopyFiles(t, dstDir, map[string][]byte{
		dbName:                        db,
		dbName + "-integrity.v1.json": man,
	})
	return filepath.Join(dstDir, dbName)
}

func t051AssertSafeError(t *testing.T, err error, forbidden ...string) {
	t.Helper()
	if err == nil {
		t.Fatal("expected fail-closed error, got nil")
	}
	msg := err.Error()
	lower := strings.ToLower(msg)
	for _, f := range forbidden {
		if f != "" && strings.Contains(msg, f) {
			t.Fatalf("error leaked forbidden token %q: %v", f, err)
		}
	}
	for _, raw := range []string{"malformed", "sqlite_", "file is not a database", "(26)"} {
		if strings.Contains(lower, raw) {
			t.Fatalf("error leaked raw detail %q: %v", raw, err)
		}
	}
}

func t051AssertNoWALSidecars(t *testing.T, dbPath string) {
	t.Helper()
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Lstat(dbPath + suffix); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected sidecar %s present (err=%v)", dbPath+suffix, err)
		}
	}
}

func t051OpenRawImmutable(t *testing.T, dbPath string) *sql.DB {
	t.Helper()
	abs, err := filepath.Abs(dbPath)
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	slash := filepath.ToSlash(abs)
	if !strings.HasPrefix(slash, "/") {
		slash = "/" + slash
	}
	u := &url.URL{Scheme: "file", Path: slash}
	q := u.Query()
	q.Set("mode", "ro")
	q.Set("immutable", "1")
	u.RawQuery = q.Encode()
	db, err := sql.Open(sqliteDriverName, u.String())
	if err != nil {
		t.Fatalf("raw immutable open: %v", err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// TestT051ManifestGoldenVectors pins the canonical JSON and the exact
// domain-separated digest byte encoding.
func TestT051ManifestGoldenVectors(t *testing.T) {
	pattern := make([]byte, 8192)
	for i := range pattern {
		pattern[i] = byte(i % 256)
	}
	meta := integrityManifest{
		FormatVersion: 1,
		Algorithm:     "sha256",
		PageSize:      4096,
		PageCount:     2,
		DBSizeBytes:   8192,
	}
	sum, err := hashIntegrityPayload(context.Background(), meta, bytes.NewReader(pattern), int64(len(pattern)))
	if err != nil {
		t.Fatalf("hashIntegrityPayload: %v", err)
	}
	const wantDigest = "d7d06b3fb11c80cc88f9aed05e44ac6a5ea4cdf52c678fbf8509565f57f3dd3f"
	if got := hex.EncodeToString(sum[:]); got != wantDigest {
		t.Fatalf("digest golden vector = %s, want %s", got, wantDigest)
	}
	meta.Digest = sum
	encoded, err := encodeIntegrityManifest(meta)
	if err != nil {
		t.Fatalf("encodeIntegrityManifest: %v", err)
	}
	const goldenJSON = `{"format_version":1,"algorithm":"sha256","page_size":4096,"page_count":2,"db_size_bytes":8192,"db_sha256":"d7d06b3fb11c80cc88f9aed05e44ac6a5ea4cdf52c678fbf8509565f57f3dd3f"}`
	if string(encoded) != goldenJSON {
		t.Fatalf("canonical manifest JSON = %s, want %s", encoded, goldenJSON)
	}
	parsed, err := parseIntegrityManifest([]byte(goldenJSON))
	if err != nil {
		t.Fatalf("parse golden manifest: %v", err)
	}
	if parsed.FormatVersion != 1 || parsed.Algorithm != "sha256" || parsed.PageSize != 4096 ||
		parsed.PageCount != 2 || parsed.DBSizeBytes != 8192 || parsed.Digest != sum {
		t.Fatalf("parsed golden manifest = %+v", parsed)
	}
	reencoded, err := encodeIntegrityManifest(parsed)
	if err != nil || !bytes.Equal(reencoded, encoded) {
		t.Fatalf("round-trip encode = %s err=%v, want %s", reencoded, err, encoded)
	}
}
