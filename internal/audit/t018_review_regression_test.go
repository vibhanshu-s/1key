package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestT018WrappedRootUnixFilePermissionEnforcedOnLoad(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows owner-only ACL is an accepted Phase 1 residual (T029); POSIX mode check is Unix-only")
	}
	dir := t.TempDir()
	p, err := newPassphraseRootProviderWithKDF(dir, []byte("passphrase"), t018TestKDF{})
	if err != nil {
		t.Fatalf("newPassphraseRootProviderWithKDF: %v", err)
	}
	ctx := context.Background()
	root := bytes.Repeat([]byte{0x33}, RootKeySize)
	if err := p.CreateRoot(ctx, RootRecord{RootLineage: "lineage-perm", Root: root}); err != nil {
		t.Fatalf("CreateRoot: %v", err)
	}
	path, _ := PassphraseRootItemPath(dir)
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("chmod 0644: %v", err)
	}
	if _, err := p.LoadRoot(ctx); !errors.Is(err, ErrProviderFailed) {
		t.Errorf("LoadRoot with mode 0644 error = %v, want ErrProviderFailed", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatalf("chmod 0600: %v", err)
	}
	if loaded, err := p.LoadRoot(ctx); err != nil || !bytes.Equal(loaded.Root, root) {
		t.Errorf("LoadRoot after restoring 0600 = %+v err=%v", loaded, err)
	}
}

func TestT018WrappedRootCreatedAtMetadataResidual(t *testing.T) {
	dir := t.TempDir()
	p, err := newPassphraseRootProviderWithKDF(dir, []byte("passphrase"), t018TestKDF{})
	if err != nil {
		t.Fatalf("newPassphraseRootProviderWithKDF: %v", err)
	}
	ctx := context.Background()
	root := bytes.Repeat([]byte{0x44}, RootKeySize)
	if err := p.CreateRoot(ctx, RootRecord{RootLineage: "lineage-created-at", Root: root}); err != nil {
		t.Fatalf("CreateRoot: %v", err)
	}
	path, _ := PassphraseRootItemPath(dir)
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatalf("read item: %v", err)
	}
	var item map[string]any
	if err := json.Unmarshal(raw, &item); err != nil {
		t.Fatalf("unmarshal item: %v", err)
	}
	// Documented accepted metadata-only residual: created_at is outside the
	// canonical-header AAD; altering it to another valid
	// timestamp does not affect key material, lineage, algorithm or KDF params.
	item["created_at"] = "2030-01-01T00:00:00Z"
	mutated, err := json.Marshal(item)
	if err != nil {
		t.Fatalf("marshal mutated item: %v", err)
	}
	if err := os.WriteFile(path, mutated, 0o600); err != nil {
		t.Fatalf("write mutated item: %v", err)
	}
	if loaded, err := p.LoadRoot(ctx); err != nil || loaded.RootLineage != "lineage-created-at" || !bytes.Equal(loaded.Root, root) {
		t.Errorf("created_at metadata-only residual load = %+v err=%v", loaded, err)
	}
	item["created_at"] = "not-a-timestamp"
	mutated, _ = json.Marshal(item)
	if err := os.WriteFile(path, mutated, 0o600); err != nil {
		t.Fatalf("write invalid timestamp: %v", err)
	}
	if _, err := p.LoadRoot(ctx); !errors.Is(err, ErrWrappedRootInvalid) {
		t.Errorf("invalid created_at error = %v, want ErrWrappedRootInvalid", err)
	}
}
