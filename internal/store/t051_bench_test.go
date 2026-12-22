package store

// informational benchmarks + relative bound logging. Local evidence only;
// no production SLO claim.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func t051BenchFile(b *testing.B, size int64) (string, integrityManifest) {
	b.Helper()
	path := filepath.Join(b.TempDir(), fmt.Sprintf("fixture-%d.bin", size))
	f, err := os.Create(path)
	if err != nil {
		b.Fatalf("create fixture: %v", err)
	}
	chunk := make([]byte, 64*1024)
	for i := range chunk {
		chunk[i] = byte((i*7 + 3) % 253)
	}
	for written := int64(0); written < size; {
		n := int64(len(chunk))
		if size-written < n {
			n = size - written
		}
		if _, err := f.Write(chunk[:n]); err != nil {
			_ = f.Close()
			b.Fatalf("write fixture: %v", err)
		}
		written += n
	}
	if err := f.Close(); err != nil {
		b.Fatalf("close fixture: %v", err)
	}
	meta := integrityManifest{
		FormatVersion: 1,
		Algorithm:     "sha256",
		PageSize:      4096,
		PageCount:     size / 4096,
		DBSizeBytes:   size,
	}
	return path, meta
}

func BenchmarkT051ManifestHash(b *testing.B) {
	ctx := context.Background()
	for _, size := range []int64{1 << 20, 16 << 20, 64 << 20} {
		b.Run(fmt.Sprintf("%dMiB", size>>20), func(b *testing.B) {
			path, meta := t051BenchFile(b, size)
			b.ReportAllocs()
			b.SetBytes(size)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				f, err := os.Open(path)
				if err != nil {
					b.Fatalf("open fixture: %v", err)
				}
				if _, err := hashIntegrityPayload(ctx, meta, f, size); err != nil {
					_ = f.Close()
					b.Fatalf("hashIntegrityPayload: %v", err)
				}
				_ = f.Close()
			}
		})
	}
}

func BenchmarkT051ManifestHashRawSHA256(b *testing.B) {
	for _, size := range []int64{1 << 20, 16 << 20, 64 << 20} {
		b.Run(fmt.Sprintf("%dMiB", size>>20), func(b *testing.B) {
			path, _ := t051BenchFile(b, size)
			b.ReportAllocs()
			b.SetBytes(size)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				data, err := os.ReadFile(path)
				if err != nil {
					b.Fatalf("read fixture: %v", err)
				}
				_ = sha256.Sum256(data)
			}
		})
	}
}

// BenchmarkT051ManifestHashRelative logs the same-run ratio vs raw
// os.ReadFile+sha256 (no gate inside benchmarks).
func BenchmarkT051ManifestHashRelative(b *testing.B) {
	ctx := context.Background()
	const size = 16 << 20
	path, meta := t051BenchFile(b, size)
	b.Run("streaming", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(size)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			f, err := os.Open(path)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := hashIntegrityPayload(ctx, meta, f, size); err != nil {
				_ = f.Close()
				b.Fatal(err)
			}
			_ = f.Close()
		}
	})
	b.Run("raw-read-sha256", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(size)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			data, err := os.ReadFile(path)
			if err != nil {
				b.Fatal(err)
			}
			_ = sha256.Sum256(data)
		}
	})
}

func BenchmarkT051OpenVerified(b *testing.B) {
	ctx := context.Background()
	dir := b.TempDir()
	path := filepath.Join(dir, "open-verified.db")
	cfg := Config{Path: path, BusyTimeout: time.Second}
	if err := Init(ctx, cfg); err != nil {
		b.Fatalf("Init: %v", err)
	}
	s, err := Open(ctx, cfg)
	if err != nil {
		b.Fatalf("seed Open: %v", err)
	}
	payload := strings.Repeat("v", 512)
	if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "CREATE TABLE open_verified(id INTEGER PRIMARY KEY, value TEXT NOT NULL)"); err != nil {
			return err
		}
		for i := 1; i <= 200; i++ {
			if _, err := tx.ExecContext(ctx, "INSERT INTO open_verified(id, value) VALUES (?, ?)", i, fmt.Sprintf("%d-%s", i, payload)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		_ = s.Close()
		b.Fatalf("seed write: %v", err)
	}
	if err := s.Close(); err != nil {
		b.Fatalf("seed Close: %v", err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s, err := Open(ctx, cfg)
		if err != nil {
			b.Fatalf("Open: %v", err)
		}
		if s.IntegrityManifestStatus().State != IntegrityManifestVerified {
			_ = s.Close()
			b.Fatal("manifest not verified")
		}
		if err := s.Close(); err != nil {
			b.Fatalf("Close: %v", err)
		}
	}
}
