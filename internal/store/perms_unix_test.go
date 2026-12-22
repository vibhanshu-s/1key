//go:build unix

package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestInsecureDataDirectoryPermissionsRejected(t *testing.T) {
	cases := []struct {
		name string
		mode os.FileMode
	}{
		{"group writable", 0o770},
		{"world writable", 0o707},
		{"group and world writable", 0o777},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			dataDir := filepath.Join(root, "data")
			if err := os.Mkdir(dataDir, 0o700); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			if err := os.Chmod(dataDir, tc.mode); err != nil {
				t.Fatalf("chmod: %v", err)
			}
			t.Cleanup(func() { _ = os.Chmod(dataDir, 0o700) })

			s, err := Open(context.Background(), Config{
				Path:        filepath.Join(dataDir, "1api.db"),
				BusyTimeout: 100 * time.Millisecond,
			})
			if err == nil {
				_ = s.Close()
				t.Fatal("Open succeeded in insecure data directory")
			}
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("Open insecure data directory error = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

func TestOwnerOnlyDataDirectoryAllowed(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	if err := os.Mkdir(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Chmod(dataDir, 0o700); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	cfg := Config{
		Path:        filepath.Join(dataDir, "1api.db"),
		BusyTimeout: 100 * time.Millisecond,
	}
	if err := Init(context.Background(), cfg); err != nil {
		t.Fatalf("Init in owner-only directory: %v", err)
	}
	s, err := Open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Open in owner-only directory: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}
