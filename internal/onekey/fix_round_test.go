package onekey

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type modeFileInfo struct {
	os.FileInfo
	mode os.FileMode
}

func (m modeFileInfo) Mode() os.FileMode { return m.mode }

// Fix round 8: "empty" and "too long" (and short / bad characters) give
// distinct, actionable messages instead of one combined error.
func TestSecretErrorMessagesAreSpecific(t *testing.T) {
	ctx := context.Background()
	svc, _ := newTestService(t)
	cases := []struct {
		name     string
		secret   []byte
		want     error
		contains string
	}{
		{"empty", nil, ErrKeyEmpty, "empty"},
		{"empty-after-trim", []byte(" \r\n\t "), ErrKeyEmpty, "empty"},
		{"too-short", []byte("short"), ErrKeyTooShort, "too short"},
		{"too-long", bytes.Repeat([]byte("a"), maxSecretLen+1), ErrKeyTooLong, "too long"},
		{"space", []byte("sk-with space-12345"), ErrKeyBadChars, "spaces"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := svc.AddKey(ctx, AddKeyRequest{Name: "openai", Provider: "openai", Secret: append([]byte(nil), tc.secret...)})
			if !errors.Is(err, tc.want) {
				t.Fatalf("AddKey err = %v, want %v", err, tc.want)
			}
			if !strings.Contains(err.Error(), tc.contains) {
				t.Fatalf("AddKey err %q does not mention %q", err, tc.contains)
			}
			if strings.Contains(err.Error(), "empty or too long") {
				t.Fatalf("combined message returned: %q", err)
			}
			rerr := svc.RotateKey(ctx, "openai", "api.openai.com", append([]byte(nil), tc.secret...))
			// RotateKey checks the secret before looking up the key.
			if !errors.Is(rerr, tc.want) {
				t.Fatalf("RotateKey err = %v, want %v", rerr, tc.want)
			}
		})
	}
	if _, err := svc.AddKey(ctx, AddKeyRequest{Name: "openai", Provider: "openai", Secret: []byte("sk-validkey1234567")}); err != nil {
		t.Fatalf("valid key rejected: %v", err)
	}
}

// Review F-05: VerifyPassphrase must use the active KEK version from vault
// metadata, not a hardcoded 1.
func TestVerifyPassphraseUsesActiveKEKVersion(t *testing.T) {
	ctx := context.Background()
	svc, _ := newTestService(t)
	if err := svc.VerifyPassphrase(ctx, []byte(testPass)); err != nil {
		t.Fatalf("VerifyPassphrase right pass: %v", err)
	}
	if err := svc.VerifyPassphrase(ctx, []byte("wrong-passphrase-123")); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("VerifyPassphrase wrong pass err = %v", err)
	}
	// Point vault metadata at an inactive KEK version 2 (no v2 item exists).
	// A hardcoded version 1 would still accept the passphrase here.
	if err := svc.st.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE vault_kek_meta SET kek_version = 2 WHERE id = 1`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := svc.VerifyPassphrase(ctx, []byte(testPass)); err == nil {
		t.Fatal("VerifyPassphrase accepted the passphrase against hardcoded KEK version 1 although the active version is 2")
	}
}

// Review F-02: a symlink (or any non-regular .env) is refused before it is
// read, so its target's contents are never copied into 1Key's .env.
func TestWriteEnvVarsRefusesSymlinkAndNonRegular(t *testing.T) {
	ctx := context.Background()
	svc, _ := newTestService(t)
	if _, err := svc.AddKey(ctx, AddKeyRequest{Name: "openai", Provider: "openai", Secret: []byte("sk-testtesttesttest0009")}); err != nil {
		t.Fatal(err)
	}

	t.Run("symlink-code-path", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, ".env")
		orig := "KEEP=1\n"
		if err := os.WriteFile(path, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}
		old := lstatFile
		defer func() { lstatFile = old }()
		lstatFile = func(name string) (os.FileInfo, error) {
			if filepath.Clean(name) == filepath.Clean(path) {
				fi, err := old(name)
				if err != nil {
					return nil, err
				}
				return modeFileInfo{FileInfo: fi, mode: os.ModeSymlink | 0o777}, nil
			}
			return old(name)
		}
		err := writeEnvVars(path, map[string]string{"OPENAI_API_KEY": "1k_new"})
		if err == nil || !strings.Contains(err.Error(), "symbolic link") {
			t.Fatalf("writeEnvVars err = %v, want symbolic-link refusal", err)
		}
		if b, _ := os.ReadFile(path); string(b) != orig {
			t.Fatalf("file changed despite refusal: %q", b)
		}
	})

	t.Run("real-link-or-junction", func(t *testing.T) {
		proj := t.TempDir()
		link := filepath.Join(proj, ".env")
		targetFile := filepath.Join(proj, "target.txt")
		const canary = "TARGET-CONTENT-MUST-NOT-BE-COPIED\n"
		if err := os.WriteFile(targetFile, []byte(canary), 0o600); err != nil {
			t.Fatal(err)
		}
		made := false
		if err := os.Symlink(targetFile, link); err == nil {
			made = true
		} else if runtime.GOOS == "windows" {
			// Non-privileged Windows hosts cannot create file symlinks; an
			// NTFS directory junction is a real reparse point and exercises
			// the same "never touch a non-regular .env" refusal.
			targetDir := filepath.Join(proj, "targetdir")
			if err := os.MkdirAll(targetDir, 0o700); err != nil {
				t.Fatal(err)
			}
			inner := filepath.Join(targetDir, "keep.txt")
			if err := os.WriteFile(inner, []byte(canary), 0o600); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, targetDir).CombinedOutput(); err == nil {
				made = true
				// UseProject must refuse and roll back its placeholder.
				if _, err := svc.UseProject(ctx, proj, []string{"openai"}, 0, 4777); err == nil {
					t.Fatal("UseProject accepted a junctioned .env")
				} else if !strings.Contains(err.Error(), "not a regular file") && !strings.Contains(err.Error(), "symbolic link") {
					t.Fatalf("unexpected error for junction: %v", err)
				}
				if b, _ := os.ReadFile(inner); string(b) != canary {
					t.Fatalf("junction target changed: %q", b)
				}
				if _, statErr := os.Lstat(link); statErr != nil {
					t.Fatal("junction was removed")
				}
				phs, _ := svc.ListPlaceholders(ctx)
				for _, p := range phs {
					if p.Status == "active" {
						t.Fatalf("placeholder left active after refused use: %+v", p)
					}
				}
				return
			} else {
				t.Logf("could not create junction: %v (%s)", err, out)
			}
		}
		if !made {
			t.Skip("cannot create a real symlink or junction on this host")
		}
		if _, err := svc.UseProject(ctx, proj, []string{"openai"}, 0, 4777); err == nil {
			t.Fatal("UseProject accepted a symlinked .env")
		} else if !strings.Contains(err.Error(), "symbolic link") {
			t.Fatalf("unexpected error for symlink: %v", err)
		}
		b, err := os.ReadFile(targetFile)
		if err != nil || string(b) != canary {
			t.Fatalf("symlink target changed: %q, %v", b, err)
		}
		if b, _ := os.ReadFile(targetFile); strings.Contains(string(b), "1k_") {
			t.Fatal("placeholder written through the symlink")
		}
		phs, _ := svc.ListPlaceholders(ctx)
		for _, p := range phs {
			if p.Status == "active" {
				t.Fatalf("placeholder left active after refused use: %+v", p)
			}
		}
	})
}
