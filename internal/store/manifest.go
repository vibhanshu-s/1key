package store

// The check file: a SHA-256 of the whole database, written when 1Key closes
// normally. It finds damage, not tampering: it has no key, and whoever can
// change the database can change it too. A store without one still opens.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	integrityManifestFormatVersion = 1
	integrityManifestAlgorithm     = "sha256"
	integrityManifestMaxBytes      = 4096
	integrityManifestSuffix        = "-integrity.v1.json"
	integrityManifestTempPrefix    = ".1api-integrity-"
	integrityManifestTempSuffix    = ".tmp"
	integrityManifestDomainLabel   = "1API-store-integrity-manifest-v1"
	integrityHashBufferSize        = 64 * 1024
)

// IntegrityManifestState is the manifest verification state reported by Open.
type IntegrityManifestState string

const (
	// IntegrityManifestAbsent means no manifest file was present; this is
	// allowed for upgrade compatibility and reported as unverified.
	IntegrityManifestAbsent IntegrityManifestState = "absent"
	// IntegrityManifestVerified means the manifest parsed strictly and its
	// metadata and digest matched the main DB file before SQLite opened.
	IntegrityManifestVerified IntegrityManifestState = "verified"
	// IntegrityManifestSkippedWAL means a valid non-empty WAL was present, so
	// manifest verification was skipped.
	IntegrityManifestSkippedWAL IntegrityManifestState = "skipped_wal"
)

// IntegrityManifestStatus reports the manifest verification state from the
// last successful Open. It contains no paths or secrets.
type IntegrityManifestStatus struct {
	State         IntegrityManifestState
	FormatVersion int
	Algorithm     string
	DBPageSize    int
	DBPageCount   int64
	DBSizeBytes   int64
}

type integrityManifest struct {
	FormatVersion int
	Algorithm     string
	PageSize      int
	PageCount     int64
	DBSizeBytes   int64
	Digest        [32]byte
}

// integrityManifestPath returns the sibling manifest path for a resolved DB.
func integrityManifestPath(dbPath string) string {
	return dbPath + integrityManifestSuffix
}

func invalidIntegrityManifestError() error {
	return fmt.Errorf("%w: datastore integrity manifest is invalid", ErrStoreIntegrityMismatch)
}

func manifestMetadataMismatchError() error {
	return fmt.Errorf("%w: datastore integrity manifest metadata does not match datastore", ErrStoreIntegrityMismatch)
}

func manifestDigestMismatchError() error {
	return fmt.Errorf("%w: datastore bytes do not match integrity manifest", ErrStoreIntegrityMismatch)
}

func manifestNotRegularError() error {
	return fmt.Errorf("%w: datastore integrity manifest is not a regular file", ErrStoreIntegrityMismatch)
}

func manifestTooLargeError() error {
	return fmt.Errorf("%w: datastore integrity manifest is too large", ErrStoreIntegrityMismatch)
}

// parseStrictJSONUint parses a strict non-negative JSON integer token.
func parseStrictJSONUint(v any) (int64, bool) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	s := string(num)
	if s == "" {
		return 0, false
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

func parseStrictLowerHexDigest(s string) ([32]byte, bool) {
	var out [32]byte
	if len(s) != 64 {
		return out, false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return out, false
		}
	}
	decoded, err := hex.DecodeString(s)
	if err != nil || len(decoded) != 32 {
		return out, false
	}
	copy(out[:], decoded)
	return out, true
}

// parseIntegrityManifest strictly parses bounded manifest JSON v1.
// Duplicate keys (including escaped variants), unknown fields, trailing data,
// wrong types/versions/algorithms and inconsistent metadata are rejected.
func parseIntegrityManifest(data []byte) (integrityManifest, error) {
	var m integrityManifest
	if len(data) == 0 || len(data) > integrityManifestMaxBytes {
		return m, invalidIntegrityManifestError()
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return m, invalidIntegrityManifestError()
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return m, invalidIntegrityManifestError()
	}
	seen := make(map[string]bool, 6)
	var formatVersion, pageSize, pageCount, dbSize int64
	var algorithm, digestHex string
	var haveVersion, haveAlg, havePS, havePC, haveSize, haveDigest bool
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return m, invalidIntegrityManifestError()
		}
		key, ok := keyTok.(string)
		if !ok {
			return m, invalidIntegrityManifestError()
		}
		if seen[key] {
			return m, invalidIntegrityManifestError()
		}
		seen[key] = true
		valTok, err := dec.Token()
		if err != nil {
			return m, invalidIntegrityManifestError()
		}
		switch key {
		case "format_version":
			n, ok := parseStrictJSONUint(valTok)
			if !ok {
				return m, invalidIntegrityManifestError()
			}
			formatVersion, haveVersion = n, true
		case "algorithm":
			s, ok := valTok.(string)
			if !ok {
				return m, invalidIntegrityManifestError()
			}
			algorithm, haveAlg = s, true
		case "page_size":
			n, ok := parseStrictJSONUint(valTok)
			if !ok {
				return m, invalidIntegrityManifestError()
			}
			pageSize, havePS = n, true
		case "page_count":
			n, ok := parseStrictJSONUint(valTok)
			if !ok {
				return m, invalidIntegrityManifestError()
			}
			pageCount, havePC = n, true
		case "db_size_bytes":
			n, ok := parseStrictJSONUint(valTok)
			if !ok {
				return m, invalidIntegrityManifestError()
			}
			dbSize, haveSize = n, true
		case "db_sha256":
			s, ok := valTok.(string)
			if !ok {
				return m, invalidIntegrityManifestError()
			}
			digestHex, haveDigest = s, true
		default:
			return m, invalidIntegrityManifestError()
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return m, invalidIntegrityManifestError()
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		return m, invalidIntegrityManifestError()
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return m, invalidIntegrityManifestError()
	}
	if !haveVersion || !haveAlg || !havePS || !havePC || !haveSize || !haveDigest {
		return m, invalidIntegrityManifestError()
	}
	if formatVersion != integrityManifestFormatVersion || algorithm != integrityManifestAlgorithm {
		return m, invalidIntegrityManifestError()
	}
	if pageSize < minSQLitePageSize || pageSize > maxSQLitePageSize || pageSize&(pageSize-1) != 0 {
		return m, invalidIntegrityManifestError()
	}
	if pageCount < 1 || pageCount > int64(maxSQLitePageNo) {
		return m, invalidIntegrityManifestError()
	}
	if dbSize <= 0 || pageCount > (1<<63-1)/pageSize || pageCount*pageSize != dbSize {
		return m, invalidIntegrityManifestError()
	}
	digest, ok := parseStrictLowerHexDigest(digestHex)
	if !ok {
		return m, invalidIntegrityManifestError()
	}
	m = integrityManifest{
		FormatVersion: int(formatVersion),
		Algorithm:     algorithm,
		PageSize:      int(pageSize),
		PageCount:     pageCount,
		DBSizeBytes:   dbSize,
		Digest:        digest,
	}
	return m, nil
}

func encodeIntegrityManifest(m integrityManifest) ([]byte, error) {
	wire := struct {
		FormatVersion int    `json:"format_version"`
		Algorithm     string `json:"algorithm"`
		PageSize      int    `json:"page_size"`
		PageCount     int64  `json:"page_count"`
		DBSizeBytes   int64  `json:"db_size_bytes"`
		DBSHA256      string `json:"db_sha256"`
	}{
		FormatVersion: m.FormatVersion,
		Algorithm:     m.Algorithm,
		PageSize:      m.PageSize,
		PageCount:     m.PageCount,
		DBSizeBytes:   m.DBSizeBytes,
		DBSHA256:      hex.EncodeToString(m.Digest[:]),
	}
	data, err := json.Marshal(&wire)
	if err != nil || len(data) > integrityManifestMaxBytes {
		return nil, fmt.Errorf("%w: encode datastore integrity manifest", ErrStoreIO)
	}
	return data, nil
}

func newIntegrityDigest(meta integrityManifest) hash.Hash {
	h := sha256.New()
	h.Write([]byte(integrityManifestDomainLabel))
	var fields [24]byte
	binary.LittleEndian.PutUint32(fields[0:4], uint32(meta.FormatVersion))
	binary.LittleEndian.PutUint32(fields[4:8], uint32(meta.PageSize))
	binary.LittleEndian.PutUint64(fields[8:16], uint64(meta.PageCount))
	binary.LittleEndian.PutUint64(fields[16:24], uint64(meta.DBSizeBytes))
	h.Write(fields[:])
	return h
}

// hashIntegrityPayload streams exactly size bytes from r into the
// domain-separated SHA-256 digest using one fixed 64 KiB buffer (O(1) memory,
// one sequential pass) and honors context cancellation.
func hashIntegrityPayload(ctx context.Context, meta integrityManifest, r io.Reader, size int64) ([32]byte, error) {
	var zero [32]byte
	if ctx == nil {
		ctx = context.Background()
	}
	if size < 0 || r == nil {
		return zero, fmt.Errorf("%w: invalid integrity manifest hash input", ErrStoreIO)
	}
	h := newIntegrityDigest(meta)
	buf := make([]byte, integrityHashBufferSize)
	remaining := size
	for remaining > 0 {
		if err := ctx.Err(); err != nil {
			return zero, fmt.Errorf("%w: operation canceled or timed out", ErrStoreIO)
		}
		want := int64(len(buf))
		if remaining < want {
			want = remaining
		}
		n, err := r.Read(buf[:want])
		if n > 0 {
			if int64(n) > want {
				return zero, fmt.Errorf("%w: read datastore for integrity manifest", ErrStoreIO)
			}
			h.Write(buf[:n])
			remaining -= int64(n)
		}
		if remaining == 0 {
			break
		}
		if n == 0 && err == nil {
			return zero, fmt.Errorf("%w: read datastore for integrity manifest", ErrStoreIO)
		}
		if err != nil {
			return zero, fmt.Errorf("%w: read datastore for integrity manifest", ErrStoreIO)
		}
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

// readIntegrityManifestStrict reads a present manifest with a no-follow handle
// and strict size/type/JSON validation. It returns present=false when absent.
func readIntegrityManifestStrict(manifestPath string) (integrityManifest, bool, error) {
	var zero integrityManifest
	info, err := os.Lstat(manifestPath)
	if errors.Is(err, os.ErrNotExist) {
		return zero, false, nil
	}
	if err != nil {
		return zero, false, fmt.Errorf("%w: stat datastore integrity manifest", ErrStoreIO)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return zero, false, manifestNotRegularError()
	}
	if info.Size() > integrityManifestMaxBytes {
		return zero, false, manifestTooLargeError()
	}
	// Read the manifest through a read-only no-follow handle: a regular
	// read-only manifest (for example mode 0444 or the Windows read-only
	// attribute) must verify normally rather than being mislabeled as
	// "not a regular file"; only permission denial maps to ErrStoreReadOnly.
	f, err := openReadOnlyFileNoFollow(manifestPath)
	if err != nil {
		if errors.Is(err, ErrInvalidConfig) {
			return zero, false, manifestNotRegularError()
		}
		if errors.Is(err, ErrStoreReadOnly) {
			return zero, false, fmt.Errorf("%w: datastore integrity manifest is unreadable", ErrStoreReadOnly)
		}
		return zero, false, fmt.Errorf("%w: open datastore integrity manifest", ErrStoreIO)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return zero, false, fmt.Errorf("%w: stat datastore integrity manifest", ErrStoreIO)
	}
	if !fi.Mode().IsRegular() {
		return zero, false, manifestNotRegularError()
	}
	if fi.Size() > integrityManifestMaxBytes {
		return zero, false, manifestTooLargeError()
	}
	data, err := io.ReadAll(io.LimitReader(f, integrityManifestMaxBytes+1))
	if err != nil {
		return zero, false, fmt.Errorf("%w: read datastore integrity manifest", ErrStoreIO)
	}
	if len(data) > integrityManifestMaxBytes {
		return zero, false, manifestTooLargeError()
	}
	m, err := parseIntegrityManifest(data)
	if err != nil {
		return zero, false, err
	}
	return m, true, nil
}

// writeIntegrityManifestAtomic atomically writes the canonical manifest bytes
// via temp file + fsync + rename in the DB directory (owner-only through handle
// where supported; stale temp cleanup best effort).
func writeIntegrityManifestAtomic(dbPath string, m integrityManifest) error {
	parent := filepath.Dir(dbPath)
	finalPath := integrityManifestPath(dbPath)
	if info, err := os.Lstat(finalPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return manifestNotRegularError()
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: stat datastore integrity manifest", ErrStoreIO)
	}
	data, err := encodeIntegrityManifest(m)
	if err != nil {
		return err
	}
	cleanupStaleIntegrityTempFiles(parent)
	tmp, err := os.CreateTemp(parent, integrityManifestTempPrefix+"*"+integrityManifestTempSuffix)
	if err != nil {
		return fmt.Errorf("%w: create datastore integrity manifest", ErrStoreIO)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := secureFilePermissions(tmp); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("%w: secure datastore integrity manifest", ErrStoreIO)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("%w: write datastore integrity manifest", ErrStoreIO)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("%w: sync datastore integrity manifest", ErrStoreIO)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("%w: close datastore integrity manifest", ErrStoreIO)
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		return fmt.Errorf("%w: publish datastore integrity manifest", ErrStoreIO)
	}
	cleanup = false
	syncDirBestEffort(parent)
	return nil
}

// writeIntegrityManifest is an in-package indirection for tests to inject
// manifest write failures deterministically; production uses the atomic writer.
var writeIntegrityManifest = writeIntegrityManifestAtomic

func syncDirBestEffort(dir string) {
	f, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = f.Sync()
	_ = f.Close()
}

func cleanupStaleIntegrityTempFiles(parent string) {
	entries, err := os.ReadDir(parent)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() {
			continue
		}
		if strings.HasPrefix(name, integrityManifestTempPrefix) && strings.HasSuffix(name, integrityManifestTempSuffix) {
			_ = os.Remove(filepath.Join(parent, name))
		}
	}
}

func digestEqual(a, b [32]byte) bool {
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}
