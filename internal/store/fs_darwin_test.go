//go:build darwin

package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestDarwinCheckFilesystemMissingParent(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing-parent", "1api.db")

	// checkFilesystem must not misclassify a missing local parent as a
	// network filesystem; Open must fail later with ErrStoreIO.
	if err := checkFilesystem(missing); err != nil {
		t.Fatalf("checkFilesystem(missing local parent) = %v, want nil classification", err)
	}
	s, err := Open(t.Context(), Config{Path: missing, BusyTimeout: 100 * time.Millisecond})
	if err == nil {
		_ = s.Close()
		t.Fatal("Open succeeded with missing parent directory")
	}
	if !errors.Is(err, ErrStoreIO) {
		t.Fatalf("Open missing parent = %v, want ErrStoreIO", err)
	}
}
