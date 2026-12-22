package store

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const t051GoldenJSON = `{"format_version":1,"algorithm":"sha256","page_size":4096,"page_count":2,"db_size_bytes":8192,"db_sha256":"d7d06b3fb11c80cc88f9aed05e44ac6a5ea4cdf52c678fbf8509565f57f3dd3f"}`

func TestT051ManifestStrictParsing(t *testing.T) {
	valid := t051GoldenJSON
	cases := []struct {
		name string
		in   string
	}{
		{"empty", ""},
		{"truncated", valid[:len(valid)/2]},
		{"not object", `[]`},
		{"trailing object", valid + `{}`},
		{"trailing token", valid + ` 1`},
		{"unknown field", strings.Replace(valid, `{"format_version":1,`, `{"extra":1,"format_version":1,`, 1)},
		{"duplicate key", strings.Replace(valid, `{"format_version":1,`, `{"format_version":1,"format_version":1,`, 1)},
		{"escaped duplicate key", strings.Replace(valid, `{"format_version":1,`, `{"format_version":1,"\u0066ormat_version":1,`, 1)},
		{"case variant key", strings.Replace(valid, `"format_version":1`, `"Format_Version":1`, 1)},
		{"missing field", strings.Replace(valid, `"algorithm":"sha256",`, ``, 1)},
		{"wrong version 2", strings.Replace(valid, `"format_version":1`, `"format_version":2`, 1)},
		{"wrong version 0", strings.Replace(valid, `"format_version":1`, `"format_version":0`, 1)},
		{"version float", strings.Replace(valid, `"format_version":1`, `"format_version":1.0`, 1)},
		{"version exponent", strings.Replace(valid, `"format_version":1`, `"format_version":1e0`, 1)},
		{"version string", strings.Replace(valid, `"format_version":1`, `"format_version":"1"`, 1)},
		{"algorithm uppercase", strings.Replace(valid, `"algorithm":"sha256"`, `"algorithm":"SHA256"`, 1)},
		{"algorithm other", strings.Replace(valid, `"algorithm":"sha256"`, `"algorithm":"sha512"`, 1)},
		{"algorithm number", strings.Replace(valid, `"algorithm":"sha256"`, `"algorithm":1`, 1)},
		{"page size small", strings.Replace(valid, `"page_size":4096`, `"page_size":100`, 1)},
		{"page size non-power-of-two", strings.Replace(valid, `"page_size":4096`, `"page_size":4095`, 1)},
		{"page size string", strings.Replace(valid, `"page_size":4096`, `"page_size":"4096"`, 1)},
		{"page count zero", strings.Replace(valid, `"page_count":2`, `"page_count":0`, 1)},
		{"page count negative", strings.Replace(valid, `"page_count":2`, `"page_count":-1`, 1)},
		{"page count overflow", strings.Replace(valid, `"page_count":2`, `"page_count":999999999999999999999999`, 1)},
		{"size negative", strings.Replace(valid, `"db_size_bytes":8192`, `"db_size_bytes":-1`, 1)},
		{"size zero", strings.Replace(valid, `"db_size_bytes":8192`, `"db_size_bytes":0`, 1)},
		{"size overflow", strings.Replace(valid, `"db_size_bytes":8192`, `"db_size_bytes":999999999999999999999999`, 1)},
		{"size inconsistent", strings.Replace(valid, `"db_size_bytes":8192`, `"db_size_bytes":8193`, 1)},
		{"digest uppercase", strings.Replace(valid, `d7d06b3f`, `D7D06B3F`, 1)},
		{"digest short", strings.Replace(valid, `d7d06b3fb11c80cc88f9aed05e44ac6a5ea4cdf52c678fbf8509565f57f3dd3f`, `d7d06b3f`, 1)},
		{"digest non-hex", strings.Replace(valid, `d7d06b3f`, `g7d06b3f`, 1)},
		{"digest number", strings.Replace(valid, `"db_sha256":"d7d06b3fb11c80cc88f9aed05e44ac6a5ea4cdf52c678fbf8509565f57f3dd3f"`, `"db_sha256":123`, 1)},
		{"array value", strings.Replace(valid, `"page_size":4096`, `"page_size":[4096]`, 1)},
		{"oversize", valid + strings.Repeat(" ", 4200)},
		{"canary in malformed", `{"format_version":1,"algorithm":"CANARY_T051_STRICT_9b1","bad":`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseIntegrityManifest([]byte(tc.in))
			if err == nil {
				t.Fatalf("parseIntegrityManifest accepted %s", tc.name)
			}
			if !errors.Is(err, ErrStoreIntegrityMismatch) || !errors.Is(err, ErrStoreCorrupt) {
				t.Fatalf("error = %v, want ErrStoreIntegrityMismatch wrapping ErrStoreCorrupt", err)
			}
			t051AssertSafeError(t, err, "CANARY_T051_STRICT_9b1")
		})
	}
}

func TestT051ManifestOpenStrictParsingAndPermissions(t *testing.T) {
	ctx := context.Background()
	baseDir := t.TempDir()
	_, basePath := t051SeedStore(t, baseDir, "1api.db", 8)
	validManifest, err := os.ReadFile(t051ManifestPath(basePath))
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	meta := t051ReadManifest(t, t051ManifestPath(basePath))
	dbBytes, err := os.ReadFile(basePath)
	if err != nil {
		t.Fatalf("read db: %v", err)
	}
	// Valid manifest is accepted and reports Verified.
	{
		dir := filepath.Join(t.TempDir(), "valid")
		p := t051CopyDBAndManifest(t, baseDir, dir, "1api.db")
		s, err := Open(ctx, Config{Path: p, BusyTimeout: time.Second})
		if err != nil {
			t.Fatalf("Open valid manifest: %v", err)
		}
		st := s.IntegrityManifestStatus()
		if st.State != IntegrityManifestVerified || st.FormatVersion != 1 || st.Algorithm != "sha256" ||
			st.DBPageSize != meta.PageSize || st.DBPageCount != meta.PageCount || st.DBSizeBytes != meta.DBSizeBytes {
			t.Fatalf("status = %+v, want verified matching %+v", st, meta)
		}
		if err := s.Close(); err != nil {
			t.Fatalf("Close valid: %v", err)
		}
		if runtime.GOOS != "windows" {
			if info, err := os.Stat(t051ManifestPath(p)); err == nil && info.Mode().Perm()&0o077 != 0 {
				t.Fatalf("manifest permissions = %o, want owner-only", info.Mode().Perm())
			}
		}
	}

	type variant struct {
		name   string
		mutate func(t *testing.T, manifestPath string, data []byte) []byte
	}
	variants := []variant{
		{"empty manifest", func(_ *testing.T, _ string, _ []byte) []byte { return []byte{} }},
		{"truncated manifest", func(_ *testing.T, _ string, d []byte) []byte { return d[:len(d)/2] }},
		{"oversize manifest", func(_ *testing.T, _ string, d []byte) []byte {
			return append(append([]byte{}, d...), []byte(strings.Repeat(" ", 4200))...)
		}},
		{"unknown field", func(_ *testing.T, _ string, d []byte) []byte {
			return []byte(strings.Replace(string(d), `{"format_version":1,`, `{"extra":1,"format_version":1,`, 1))
		}},
		{"duplicate key", func(_ *testing.T, _ string, d []byte) []byte {
			return []byte(strings.Replace(string(d), `{"format_version":1,`, `{"format_version":1,"format_version":1,`, 1))
		}},
		{"escaped duplicate key", func(_ *testing.T, _ string, d []byte) []byte {
			return []byte(strings.Replace(string(d), `{"format_version":1,`, `{"format_version":1,"\u0066ormat_version":1,`, 1))
		}},
		{"wrong format version", func(_ *testing.T, _ string, _ []byte) []byte {
			m := meta
			m.FormatVersion = 2
			return t051EncodeManifest(m)
		}},
		{"wrong algorithm", func(_ *testing.T, _ string, _ []byte) []byte {
			m := meta
			m.Algorithm = "SHA256"
			return t051EncodeManifest(m)
		}},
		{"manifest digest flip", func(_ *testing.T, _ string, _ []byte) []byte {
			m := meta
			m.Digest[0] ^= 0xff
			return t051EncodeManifest(m)
		}},
		{"manifest metadata mismatch", func(_ *testing.T, _ string, _ []byte) []byte {
			m := meta
			m.PageCount++
			m.DBSizeBytes = int64(m.PageSize) * m.PageCount
			return t051EncodeManifest(m)
		}},
		{"trailing json", func(_ *testing.T, _ string, d []byte) []byte { return append(append([]byte{}, d...), []byte(`{}`)...) }},
		{"non-regular manifest dir", func(t *testing.T, manifestPath string, _ []byte) []byte {
			if err := os.Remove(manifestPath); err != nil {
				t.Fatalf("remove manifest: %v", err)
			}
			if err := os.Mkdir(manifestPath, 0o700); err != nil {
				t.Fatalf("mkdir manifest path: %v", err)
			}
			return nil
		}},
	}
	for _, tc := range variants {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "case")
			p := t051CopyDBAndManifest(t, baseDir, dir, "1api.db")
			mp := t051ManifestPath(p)
			raw, _ := os.ReadFile(mp)
			if newData := tc.mutate(t, mp, raw); newData != nil {
				if err := os.WriteFile(mp, newData, 0o600); err != nil {
					t.Fatalf("write mutated manifest: %v", err)
				}
			}
			before := faultDirSnapshot(t, dir)
			s, err := Open(ctx, Config{Path: p, BusyTimeout: time.Second})
			if err == nil {
				_ = s.Close()
				t.Fatalf("Open succeeded with %s", tc.name)
			}
			if !errors.Is(err, ErrStoreIntegrityMismatch) || !errors.Is(err, ErrStoreCorrupt) {
				t.Fatalf("Open %s error = %v, want ErrStoreIntegrityMismatch wrapping ErrStoreCorrupt", tc.name, err)
			}
			t051AssertSafeError(t, err, dir)
			faultAssertNoChanges(t, before, faultDirSnapshot(t, dir))
			for _, suffix := range []string{"-wal", "-shm"} {
				if _, statErr := os.Lstat(p + suffix); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("refused Open created sidecar %s", p+suffix)
				}
			}
		})
	}

	t.Run("read-only regular manifest accepted", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "readonly")
		p := t051CopyDBAndManifest(t, baseDir, dir, "1api.db")
		mp := t051ManifestPath(p)
		if err := os.Chmod(mp, 0o444); err != nil {
			t.Skipf("chmod read-only unavailable: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(mp, 0o600) })
		s, err := Open(ctx, Config{Path: p, BusyTimeout: time.Second})
		if err != nil {
			t.Fatalf("Open with read-only regular manifest: %v", err)
		}
		if got := s.IntegrityManifestStatus().State; got != IntegrityManifestVerified {
			_ = s.Close()
			t.Fatalf("state with read-only manifest = %s, want verified", got)
		}
		// Restore write permission before Close so replacing the target works on
		// all platforms.
		if err := os.Chmod(mp, 0o600); err != nil {
			_ = s.Close()
			t.Fatalf("restore manifest permissions: %v", err)
		}
		if err := s.Close(); err != nil {
			t.Fatalf("Close after read-only manifest Open: %v", err)
		}
	})

	t.Run("symlinked manifest refused", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "symlink")
		p := t051CopyDBAndManifest(t, baseDir, dir, "1api.db")
		target := filepath.Join(t.TempDir(), "real-manifest.json")
		if err := os.WriteFile(target, validManifest, 0o600); err != nil {
			t.Fatal(err)
		}
		mp := t051ManifestPath(p)
		if err := os.Remove(mp); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, mp); err != nil {
			t.Skipf("symlink creation unavailable: %v", err)
		}
		before := faultDirSnapshot(t, dir)
		s, err := Open(ctx, Config{Path: p, BusyTimeout: time.Second})
		if err == nil {
			_ = s.Close()
			t.Fatal("Open accepted symlinked manifest")
		}
		if !errors.Is(err, ErrStoreIntegrityMismatch) || !errors.Is(err, ErrStoreCorrupt) {
			t.Fatalf("symlink manifest error = %v, want mismatch wrapping corrupt", err)
		}
		if got, _ := os.ReadFile(target); string(got) != string(validManifest) {
			t.Fatal("refused Open modified symlink target manifest")
		}
		faultAssertNoChanges(t, before, faultDirSnapshot(t, dir))
	})

	t.Run("oversize and wrong-size fail closed", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "size")
		p := t051CopyDBAndManifest(t, baseDir, dir, "1api.db")
		// Manifest still valid; DB file size changed by appending one byte.
		if err := os.WriteFile(p, append(append([]byte{}, dbBytes...), 0x00), 0o600); err != nil {
			t.Fatal(err)
		}
		before := faultDirSnapshot(t, dir)
		s, err := Open(ctx, Config{Path: p, BusyTimeout: time.Second})
		if err == nil {
			_ = s.Close()
			t.Fatal("Open succeeded on non-page-aligned db size")
		}
		if !errors.Is(err, ErrStoreCorrupt) {
			t.Fatalf("wrong-size db error = %v, want ErrStoreCorrupt", err)
		}
		t051AssertSafeError(t, err, dir)
		faultAssertNoChanges(t, before, faultDirSnapshot(t, dir))
	})

	t.Run("absent manifest allowed and reported unverified", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "absent")
		t051CopyFiles(t, dir, map[string][]byte{"1api.db": dbBytes})
		p := filepath.Join(dir, "1api.db")
		s, err := Open(ctx, Config{Path: p, BusyTimeout: time.Second})
		if err != nil {
			t.Fatalf("Open without manifest: %v", err)
		}
		st := s.IntegrityManifestStatus()
		if st.State != IntegrityManifestAbsent || st.FormatVersion != 0 || st.Algorithm != "" {
			t.Fatalf("absent status = %+v, want absent/unverified", st)
		}
		if st.DBSizeBytes != int64(len(dbBytes)) || st.DBPageSize <= 0 || st.DBPageCount <= 0 {
			t.Fatalf("absent status missing db metrics: %+v", st)
		}
		if st.State == IntegrityManifestVerified {
			t.Fatal("absent manifest must never report verified")
		}
		if err := s.Close(); err != nil {
			t.Fatalf("Close absent-manifest store: %v", err)
		}
		s2, err := Open(ctx, Config{Path: p, BusyTimeout: time.Second})
		if err != nil {
			t.Fatalf("Open after Close wrote manifest: %v", err)
		}
		if got := s2.IntegrityManifestStatus().State; got != IntegrityManifestVerified {
			t.Fatalf("state after clean Close = %s, want verified", got)
		}
		if err := s2.Close(); err != nil {
			t.Fatalf("Close reopened: %v", err)
		}
	})

	t.Run("stale integrity temp cleanup", func(t *testing.T) {
		dir := t.TempDir()
		stale := filepath.Join(dir, ".1api-integrity-stale.tmp")
		keep := filepath.Join(dir, ".1api-integrity-keep.txt")
		if err := os.WriteFile(stale, []byte("stale"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keep, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, "1api.db")
		cfg := Config{Path: p, BusyTimeout: time.Second}
		if err := Init(ctx, cfg); err != nil {
			t.Fatalf("Init with stale integrity temp: %v", err)
		}
		if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stale integrity temp was not cleaned: err=%v", err)
		}
		if _, err := os.Stat(keep); err != nil {
			t.Fatalf("Init removed unrelated file: %v", err)
		}
		s, err := Open(ctx, cfg)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if err := os.WriteFile(stale, []byte("stale2"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatalf("Close with stale temp: %v", err)
		}
		if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Close did not clean stale integrity temp: err=%v", err)
		}
		// Verify manifest digest independently after Close.
		m := t051ReadManifest(t, t051ManifestPath(p))
		ps, pc := t051PageSizeFromDB(t, p)
		want := t051ExpectedDigest(t, p, ps, pc, int64(len(mustReadFile(t, p))))
		if m.PageSize != ps || m.PageCount != pc || m.Digest != want {
			t.Fatalf("manifest after Close = %+v, want page=%d count=%d digest=%s", m, ps, pc, hex.EncodeToString(want[:]))
		}
	})
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return b
}
