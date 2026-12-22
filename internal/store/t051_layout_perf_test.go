package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestT051InitOtherStateAndLayout(t *testing.T) {
	ctx := context.Background()

	t.Run("missing db with manifest only", func(t *testing.T) {
		dir := t.TempDir()
		cfg := Config{Path: filepath.Join(dir, "1api.db"), BusyTimeout: time.Second}
		if err := os.WriteFile(t051ManifestPath(cfg.Path), []byte(`{"format_version":1}`), 0o600); err != nil {
			t.Fatal(err)
		}
		before := faultDirSnapshot(t, dir)
		if s, err := Open(ctx, cfg); err == nil {
			_ = s.Close()
			t.Fatal("Open succeeded with manifest only")
		} else if !errors.Is(err, ErrStoreStateWithoutDatastore) {
			t.Fatalf("Open manifest-only error = %v, want ErrStoreStateWithoutDatastore", err)
		}
		faultAssertNoChanges(t, before, faultDirSnapshot(t, dir))
		if err := Init(ctx, cfg); !errors.Is(err, ErrStoreAlreadyInitialized) {
			t.Fatalf("Init with manifest only = %v, want ErrStoreAlreadyInitialized", err)
		}
		faultAssertNoChanges(t, before, faultDirSnapshot(t, dir))
	})

	t.Run("missing db with manifest and audit keys state", func(t *testing.T) {
		dir := t.TempDir()
		cfg := Config{Path: filepath.Join(dir, "1api.db"), BusyTimeout: time.Second}
		if err := os.WriteFile(t051ManifestPath(cfg.Path), []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "audit"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "keys"), 0o700); err != nil {
			t.Fatal(err)
		}
		before := faultDirSnapshot(t, dir)
		if s, err := Open(ctx, cfg); err == nil {
			_ = s.Close()
			t.Fatal("Open succeeded with manifest+audit/keys and missing db")
		} else if !errors.Is(err, ErrStoreStateWithoutDatastore) {
			t.Fatalf("Open error = %v, want ErrStoreStateWithoutDatastore", err)
		}
		if err := Init(ctx, cfg); !errors.Is(err, ErrStoreAlreadyInitialized) {
			t.Fatalf("Init error = %v, want ErrStoreAlreadyInitialized", err)
		}
		faultAssertNoChanges(t, before, faultDirSnapshot(t, dir))
	})

	t.Run("repeated init leaves db and manifest identical", func(t *testing.T) {
		dir := t.TempDir()
		cfg, path := t051SeedStore(t, dir, "1api.db", 4)
		dbHash := fileSHA256(t, path)
		manHash := fileSHA256(t, t051ManifestPath(path))
		if err := Init(ctx, cfg); !errors.Is(err, ErrStoreAlreadyInitialized) {
			t.Fatalf("second Init = %v, want ErrStoreAlreadyInitialized", err)
		}
		if fileSHA256(t, path) != dbHash || fileSHA256(t, t051ManifestPath(path)) != manHash {
			t.Fatal("refused repeated Init modified db or manifest")
		}
	})

	t.Run("close with non-empty WAL writes no manifest", func(t *testing.T) {
		dir := t.TempDir()
		cfg, path := t051SeedStore(t, dir, "1api.db", 4)
		manifestBefore := mustReadFile(t, t051ManifestPath(path))
		s, err := Open(ctx, cfg)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "INSERT INTO t051_data(id, value, blob) VALUES (99, 'wal-close', ?)", []byte("x"))
			return err
		}); err != nil {
			_ = s.Close()
			t.Fatalf("WriteTx: %v", err)
		}
		origClose := s.closeDatabase
		s.closeDatabase = func() error {
			if err := origClose(); err != nil {
				return err
			}
			return os.WriteFile(path+"-wal", []byte("non-empty-wal-after-close"), 0o600)
		}
		if err := s.Close(); err != nil {
			t.Fatalf("Close with non-empty WAL sidecar: %v", err)
		}
		if !bytes.Equal(manifestBefore, mustReadFile(t, t051ManifestPath(path))) {
			t.Fatal("Close wrote manifest despite non-empty WAL")
		}
		if _, err := os.Stat(path + "-wal"); err != nil {
			t.Fatalf("expected injected WAL sidecar to remain: %v", err)
		}
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".1api-integrity-") {
				t.Fatalf("Close left integrity temp file %s", e.Name())
			}
		}
	})

	t.Run("init post-publish manifest failure is deterministic and honest", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "1api.db")
		cfg := Config{Path: path, BusyTimeout: time.Second}
		old := writeIntegrityManifest
		writeIntegrityManifest = func(string, integrityManifest) error { return errors.New("injected init manifest failure") }
		err := Init(ctx, cfg)
		writeIntegrityManifest = old
		if err != nil {
			t.Fatalf("Init with post-publish manifest failure = %v, want nil (valid DB published; manifest absent allowed)", err)
		}
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("published DB missing: %v", err)
		}
		if _, err := os.Stat(t051ManifestPath(path)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("manifest unexpectedly present after failed write: err=%v", err)
		}
		s, err := Open(ctx, cfg)
		if err != nil {
			t.Fatalf("Open after Init post-publish manifest failure: %v", err)
		}
		if got := s.IntegrityManifestStatus().State; got != IntegrityManifestAbsent {
			_ = s.Close()
			t.Fatalf("state = %s, want absent", got)
		}
		if err := s.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if _, err := os.Stat(t051ManifestPath(path)); err != nil {
			t.Fatalf("manifest not created on subsequent clean Close: %v", err)
		}
		s2, err := Open(ctx, cfg)
		if err != nil {
			t.Fatalf("Open after Close: %v", err)
		}
		if got := s2.IntegrityManifestStatus().State; got != IntegrityManifestVerified {
			_ = s2.Close()
			t.Fatalf("state after Close = %s, want verified", got)
		}
		_ = s2.Close()
	})
}

type t051TrackReader struct {
	r           io.Reader
	total       int64
	maxRequest  int
	reads       int
	cancel      context.CancelFunc
	cancelAfter int64
}

func (tr *t051TrackReader) Read(p []byte) (int, error) {
	if len(p) > tr.maxRequest {
		tr.maxRequest = len(p)
	}
	if tr.cancel != nil && tr.cancelAfter > 0 && tr.total >= tr.cancelAfter {
		tr.cancel()
		tr.cancelAfter = 0
	}
	n, err := tr.r.Read(p)
	tr.total += int64(n)
	tr.reads++
	return n, err
}

func TestT051ManifestNoPerTxCostAndBounds(t *testing.T) {
	ctx := context.Background()

	// Streaming hash uses bounded reads, one sequential pass, exact digest.
	t.Run("streaming bounded single pass and context cancellation", func(t *testing.T) {
		const size = 1 << 20
		data := make([]byte, size)
		for i := range data {
			data[i] = byte((i*31 + 7) % 251)
		}
		meta := integrityManifest{FormatVersion: 1, Algorithm: "sha256", PageSize: 4096, PageCount: size / 4096, DBSizeBytes: size}
		tr := &t051TrackReader{r: bytes.NewReader(data)}
		sum, err := hashIntegrityPayload(ctx, meta, tr, size)
		if err != nil {
			t.Fatalf("hashIntegrityPayload: %v", err)
		}
		if tr.maxRequest > integrityHashBufferSize {
			t.Fatalf("hash read request %d exceeds %d-byte buffer", tr.maxRequest, integrityHashBufferSize)
		}
		if tr.total != size {
			t.Fatalf("hash read %d bytes, want exactly %d (one sequential pass)", tr.total, size)
		}
		if tr.reads < 2 {
			t.Fatalf("expected multiple streaming reads, got %d", tr.reads)
		}
		h := sha256.New()
		h.Write([]byte("1API-store-integrity-manifest-v1"))
		var mb [24]byte
		binary.LittleEndian.PutUint32(mb[0:4], 1)
		binary.LittleEndian.PutUint32(mb[4:8], 4096)
		binary.LittleEndian.PutUint64(mb[8:16], size/4096)
		binary.LittleEndian.PutUint64(mb[16:24], size)
		h.Write(mb[:])
		h.Write(data)
		var want [32]byte
		copy(want[:], h.Sum(nil))
		if sum != want {
			t.Fatal("streaming digest does not match independent raw computation")
		}

		cctx, cancel := context.WithCancel(ctx)
		defer cancel()
		tr2 := &t051TrackReader{r: bytes.NewReader(data), cancel: cancel, cancelAfter: 128 * 1024}
		_, err = hashIntegrityPayload(cctx, meta, tr2, size)
		if err == nil || !errors.Is(err, ErrStoreIO) {
			t.Fatalf("canceled hash error = %v, want ErrStoreIO", err)
		}
		if tr2.total >= size {
			t.Fatalf("canceled hash read all %d bytes; context not honored mid-stream", tr2.total)
		}
	})

	t.Run("no manifest write inside WriteTx", func(t *testing.T) {
		dir := t.TempDir()
		cfg, path := t051SeedStore(t, dir, "1api.db", 4)
		s, err := Open(ctx, cfg)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		beforeMan := mustReadFile(t, t051ManifestPath(path))
		writes := 0
		old := writeIntegrityManifest
		writeIntegrityManifest = func(string, integrityManifest) error {
			writes++
			return errors.New("unexpected in-tx manifest write")
		}
		for i := 0; i < 10; i++ {
			if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, "INSERT INTO t051_data(id, value, blob) VALUES (?, ?, ?)", 200+i, fmt.Sprintf("tx-%d", i), []byte("v"))
				return err
			}); err != nil {
				writeIntegrityManifest = old
				_ = s.Close()
				t.Fatalf("WriteTx loop %d: %v", i, err)
			}
		}
		writeIntegrityManifest = old
		if writes != 0 {
			t.Fatalf("WriteTx triggered %d manifest writes; must be 0", writes)
		}
		if !bytes.Equal(beforeMan, mustReadFile(t, t051ManifestPath(path))) {
			t.Fatal("manifest changed while store open during WriteTx")
		}
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".1api-integrity-") {
				t.Fatalf("unexpected integrity temp %s during writes", e.Name())
			}
		}
		if err := s.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		m := t051ReadManifest(t, t051ManifestPath(path))
		if len(mustReadFile(t, t051ManifestPath(path))) > integrityManifestMaxBytes {
			t.Fatal("manifest exceeds size bound")
		}
		ps, pc := t051PageSizeFromDB(t, path)
		if m.PageSize != ps || m.PageCount != pc {
			t.Fatalf("manifest after close mismatch: %+v", m)
		}
	})

	t.Run("relative hash cost sanity bound", func(t *testing.T) {
		const size = 16 << 20
		path := filepath.Join(t.TempDir(), "relative.bin")
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		chunk := make([]byte, 64*1024)
		for i := range chunk {
			chunk[i] = byte(i * 13)
		}
		for written := 0; written < size; {
			n := len(chunk)
			if size-written < n {
				n = size - written
			}
			if _, err := f.Write(chunk[:n]); err != nil {
				_ = f.Close()
				t.Fatal(err)
			}
			written += n
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		meta := integrityManifest{FormatVersion: 1, Algorithm: "sha256", PageSize: 4096, PageCount: size / 4096, DBSizeBytes: size}
		runOurs := func() (time.Duration, error) {
			f, err := os.Open(path)
			if err != nil {
				return 0, err
			}
			defer f.Close()
			start := time.Now()
			_, err = hashIntegrityPayload(ctx, meta, f, size)
			return time.Since(start), err
		}
		runRaw := func() (time.Duration, error) {
			start := time.Now()
			data, err := os.ReadFile(path)
			if err != nil {
				return 0, err
			}
			_ = sha256.Sum256(data)
			return time.Since(start), nil
		}
		// Warmup.
		if _, err := runOurs(); err != nil {
			t.Fatalf("warmup ours: %v", err)
		}
		if _, err := runRaw(); err != nil {
			t.Fatalf("warmup raw: %v", err)
		}
		const rounds = 3
		var oursMin, rawMin time.Duration = 1 << 62, 1 << 62
		for i := 0; i < rounds; i++ {
			d, err := runOurs()
			if err != nil {
				t.Fatalf("ours: %v", err)
			}
			if d < oursMin {
				oursMin = d
			}
			d, err = runRaw()
			if err != nil {
				t.Fatalf("raw: %v", err)
			}
			if d < rawMin {
				rawMin = d
			}
		}
		ratio := float64(oursMin) / float64(rawMin)
		t.Logf("T051-10 relative hash cost (16 MiB): streaming=%s raw-read+sha256=%s ratio=%.3f on %s/%s", oursMin, rawMin, ratio, runtime.GOOS, runtime.GOARCH)
		if float64(oursMin) > 2.0*float64(rawMin)+5*float64(time.Millisecond) {
			t.Fatalf("streaming manifest hash %s exceeds 2.0x raw sha256 baseline %s (ratio %.3f)", oursMin, rawMin, ratio)
		}
	})
}

func TestT051NoNewDepsAndArchBoundaries(t *testing.T) {
	root := storeModuleRoot(t)
	storeDir := filepath.Join(root, "internal", "store")
	fset := token.NewFileSet()
	entries, err := os.ReadDir(storeDir)
	if err != nil {
		t.Fatalf("read store dir: %v", err)
	}
	foundManifest := false
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(storeDir, e.Name()), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", e.Name(), err)
		}
		for _, imp := range file.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatalf("unquote import: %v", err)
			}
			if strings.HasPrefix(path, "1api.local/core/") {
				t.Fatalf("internal/store must not import internal module package %q (no audit dependency)", path)
			}
			first := strings.Split(path, "/")[0]
			if strings.Contains(first, ".") && path != "modernc.org/sqlite" {
				t.Fatalf("unexpected non-stdlib import %q in internal/store", path)
			}
			if e.Name() == "manifest.go" {
				if strings.Contains(first, ".") {
					t.Fatalf("manifest.go must use stdlib only, found %q", path)
				}
				if path == "crypto/hmac" || path == "crypto/ed25519" {
					t.Fatalf("manifest.go must be unkeyed/sha256-only, found %q", path)
				}
			}
		}
		if e.Name() == "manifest.go" {
			foundManifest = true
			var hasSHA256 bool
			for _, imp := range file.Imports {
				if imp.Path.Value == `"crypto/sha256"` {
					hasSHA256 = true
				}
			}
			if !hasSHA256 {
				t.Fatal("manifest.go does not import crypto/sha256")
			}
		}
	}
	if !foundManifest {
		t.Fatal("manifest.go not found in internal/store")
	}

	// go.mod module set unchanged by T051.
	goMod := string(mustReadFile(t, filepath.Join(root, "go.mod")))
	allowed := map[string]bool{
		"1api.local/core":                  true,
		"golang.org/x/crypto":              true,
		"modernc.org/sqlite":               true,
		"github.com/dustin/go-humanize":    true,
		"github.com/google/uuid":           true,
		"github.com/mattn/go-isatty":       true,
		"github.com/ncruces/go-strftime":   true,
		"github.com/remyoudompheng/bigfft": true,
		"golang.org/x/sys":                 true,
		"modernc.org/libc":                 true,
		"modernc.org/mathutil":             true,
		"modernc.org/memory":               true,
	}
	for _, line := range strings.Split(goMod, "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "//") || strings.HasPrefix(trim, "module ") ||
			strings.HasPrefix(trim, "go ") || strings.HasPrefix(trim, "toolchain ") ||
			strings.HasPrefix(trim, "require") || trim == ")" {
			continue
		}
		fields := strings.Fields(trim)
		if len(fields) < 2 {
			continue
		}
		mod := fields[0]
		if strings.HasPrefix(mod, "v") {
			continue
		}
		if !allowed[mod] {
			t.Fatalf("unexpected module %q in go.mod (T051 must not add dependencies)", mod)
		}
	}
	if !strings.Contains(goMod, "modernc.org/sqlite v1.64.0") {
		t.Fatal("go.mod no longer pins modernc.org/sqlite v1.64.0")
	}

	// Error/status hygiene with a canary directory and canary manifest text.
	dir := filepath.Join(t.TempDir(), "CANARY_T051_PATH_7c01")
	_, path := t051SeedStore(t, dir, "1api.db", 4)
	manPath := t051ManifestPath(path)
	if err := os.WriteFile(manPath, []byte(`{"format_version":1,"algorithm":"CANARY_T051_ERR_4f2a","x":`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(context.Background(), Config{Path: path, BusyTimeout: time.Second})
	if err == nil {
		_ = s.Close()
		t.Fatal("Open accepted canary malformed manifest")
	}
	if !errors.Is(err, ErrStoreIntegrityMismatch) || !errors.Is(err, ErrStoreCorrupt) {
		t.Fatalf("error = %v, want mismatch wrapping corrupt", err)
	}
	t051AssertSafeError(t, err, "CANARY_T051_PATH_7c01", "CANARY_T051_ERR_4f2a", dir)
	if strings.Contains(fmt.Sprintf("%+v", IntegrityManifestStatus{}), dir) {
		t.Fatal("zero status leaked path")
	}
}
