package onekey

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"1api.local/core/internal/canary"
	"1api.local/core/internal/gateway"

	_ "modernc.org/sqlite"
)

const testPass = "test-passphrase-not-real"

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newTestService(t *testing.T) (*Service, *clock) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	if err := Init(ctx, dir, []byte(testPass)); err != nil {
		t.Fatalf("Init: %v", err)
	}
	c := &clock{t: time.Now()}
	s, err := Open(ctx, dir, Options{Now: c.now})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if err := s.Unlock(ctx, []byte(testPass)); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	return s, c
}

func fakeKey(c canary.Canary) []byte { return []byte("sk-" + c.Value) }

func TestInitRefusesWeakPassphraseAndReinit(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := Init(ctx, dir, []byte("short")); !errors.Is(err, ErrWeakPassphrase) {
		t.Fatalf("weak passphrase err = %v", err)
	}
	if err := Init(ctx, dir, []byte(testPass)); err != nil {
		t.Fatal(err)
	}
	if err := Init(ctx, dir, []byte(testPass)); !errors.Is(err, ErrAlreadyInitialized) {
		t.Fatalf("reinit err = %v", err)
	}
}

func TestOpenUninitializedSaysWhatToDo(t *testing.T) {
	_, err := Open(context.Background(), t.TempDir(), Options{})
	if !errors.Is(err, ErrNotInitialized) || !strings.Contains(err.Error(), "1key init") {
		t.Fatalf("err = %v", err)
	}
}

func TestWrongPassphraseStaysLocked(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := Init(ctx, dir, []byte(testPass)); err != nil {
		t.Fatal(err)
	}
	s, err := Open(ctx, dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Unlock(ctx, []byte("definitely-wrong")); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("Unlock wrong err = %v", err)
	}
	if !s.Locked() {
		t.Fatal("service unlocked with wrong passphrase")
	}
	if _, err := s.AddKey(ctx, AddKeyRequest{Name: "openai", Provider: "openai", Secret: []byte("sk-xxxxxxxxxxxx")}); !errors.Is(err, ErrLocked) {
		t.Fatalf("AddKey while locked err = %v", err)
	}
}

func TestAddListIssueResolveRotateRevoke(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestService(t)
	c := canary.NewRegistered("service-key")
	secretBuf := fakeKey(c)
	k, err := s.AddKey(ctx, AddKeyRequest{Name: "openai", Provider: "openai", Secret: secretBuf})
	if err != nil {
		t.Fatalf("AddKey: %v", err)
	}
	if !bytes.Equal(secretBuf, make([]byte, len(secretBuf))) {
		t.Fatal("AddKey did not wipe the caller's secret buffer")
	}
	if k.UpstreamHost != "api.openai.com" || k.Masked != MaskedKey || k.Status != "active" {
		t.Fatalf("key info = %+v", k)
	}
	if _, err := s.AddKey(ctx, AddKeyRequest{Name: "openai", Provider: "openai", Secret: fakeKey(c)}); !errors.Is(err, ErrKeyExists) {
		t.Fatalf("duplicate add err = %v", err)
	}

	proj := t.TempDir()
	tok, info, err := s.IssuePlaceholder(ctx, "openai", proj, 0)
	if err != nil {
		t.Fatalf("IssuePlaceholder: %v", err)
	}
	if !IsPlaceholderShape(tok) || strings.Contains(tok, c.Value) {
		t.Fatalf("placeholder %q has wrong shape or derives from key", tok)
	}
	if info.Hint != tok[:7]+"…" {
		t.Fatalf("hint = %q", info.Hint)
	}

	g, err := s.Resolve(ctx, "openai", tok)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if g.UpstreamHost != "api.openai.com" || g.AuthStyle != gateway.AuthBearer || g.Project != proj {
		t.Fatalf("grant = %+v", g)
	}
	var got string
	if err := g.Secret.Use(func(b []byte) error { got = string(b); return nil }); err != nil {
		t.Fatal(err)
	}
	if got != "sk-"+c.Value {
		t.Fatal("resolved secret mismatch")
	}

	// Wrong route / unknown / malformed placeholders are refused.
	if _, err := s.Resolve(ctx, "anthropic", tok); !errors.Is(err, gateway.ErrWrongRoute) {
		t.Fatalf("wrong route err = %v", err)
	}
	if _, err := s.Resolve(ctx, "openai", "1k_"+strings.Repeat("a", 48)); !errors.Is(err, gateway.ErrUnknownPlaceholder) {
		t.Fatalf("unknown placeholder err = %v", err)
	}
	if _, err := s.Resolve(ctx, "openai", "sk-real-looking"); !errors.Is(err, gateway.ErrUnknownPlaceholder) {
		t.Fatalf("malformed placeholder err = %v", err)
	}

	// Rotation: the same placeholder now yields the new key.
	c2 := canary.NewRegistered("service-key-rotated")
	if err := s.RotateKey(ctx, "openai", "api.openai.com", fakeKey(c2)); err != nil {
		t.Fatalf("RotateKey: %v", err)
	}
	g, err = s.Resolve(ctx, "openai", tok)
	if err != nil {
		t.Fatal(err)
	}
	_ = g.Secret.Use(func(b []byte) error { got = string(b); return nil })
	if got != "sk-"+c2.Value {
		t.Fatal("rotation did not take effect")
	}

	// Re-issuing for the same project revokes the old placeholder.
	tok2, _, err := s.IssuePlaceholder(ctx, "openai", proj, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Resolve(ctx, "openai", tok); !errors.Is(err, gateway.ErrRevoked) {
		t.Fatalf("superseded placeholder err = %v", err)
	}

	// Revoking the key kills every placeholder immediately.
	if err := s.RevokeKey(ctx, "openai"); err != nil {
		t.Fatalf("RevokeKey: %v", err)
	}
	if _, err := s.Resolve(ctx, "openai", tok2); !errors.Is(err, gateway.ErrRevoked) {
		t.Fatalf("revoked key err = %v", err)
	}
	if _, _, err := s.IssuePlaceholder(ctx, "openai", proj, 0); !errors.Is(err, ErrKeyRevoked) {
		t.Fatalf("issue on revoked key err = %v", err)
	}
	// Remove, then the name can be reused.
	if err := s.RemoveKey(ctx, "openai"); err != nil {
		t.Fatalf("RemoveKey: %v", err)
	}
	if _, err := s.AddKey(ctx, AddKeyRequest{Name: "openai", Provider: "openai", Secret: fakeKey(c2)}); err != nil {
		t.Fatalf("re-add after remove: %v", err)
	}
	n, err := s.VerifyAudit(ctx)
	if err != nil || n < 8 {
		t.Fatalf("VerifyAudit = %d, %v", n, err)
	}
}

func TestPlaceholderExpiry(t *testing.T) {
	ctx := context.Background()
	s, clk := newTestService(t)
	if _, err := s.AddKey(ctx, AddKeyRequest{Name: "claude", Provider: "anthropic", Secret: []byte("sk-ant-test-0000000000")}); err != nil {
		t.Fatal(err)
	}
	tok, _, err := s.IssuePlaceholder(ctx, "claude", t.TempDir(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	g, err := s.Resolve(ctx, "claude", tok)
	if err != nil {
		t.Fatal(err)
	}
	g.Secret.Release()
	clk.t = clk.t.Add(2 * time.Hour)
	if _, err := s.Resolve(ctx, "claude", tok); !errors.Is(err, gateway.ErrExpired) {
		t.Fatalf("expired err = %v", err)
	}
}

func TestLockBlocksResolve(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestService(t)
	if _, err := s.AddKey(ctx, AddKeyRequest{Name: "gem", Provider: "gemini", Secret: []byte("AIzaTESTTESTTESTTEST")}); err != nil {
		t.Fatal(err)
	}
	tok, _, _ := s.IssuePlaceholder(ctx, "gem", t.TempDir(), 0)
	s.Lock()
	if _, err := s.Resolve(ctx, "gem", tok); !errors.Is(err, gateway.ErrLocked) {
		t.Fatalf("locked resolve err = %v", err)
	}
	// Metadata stays readable while locked.
	keys, err := s.ListKeys(ctx)
	if err != nil || len(keys) != 1 {
		t.Fatalf("ListKeys locked = %v, %v", keys, err)
	}
	if err := s.Unlock(ctx, []byte(testPass)); err != nil {
		t.Fatal(err)
	}
	// The saved key is usable again, but only with a new virtual key: the
	// old one ended with the session (owner rule, 2026-12-18).
	if _, err := s.Resolve(ctx, "gem", tok); !errors.Is(err, gateway.ErrRevoked) {
		t.Fatalf("old virtual key after unlock: %v", err)
	}
	tok, _, _ = s.IssuePlaceholder(ctx, "gem", t.TempDir(), 0)
	g, err := s.Resolve(ctx, "gem", tok)
	if err != nil {
		t.Fatal(err)
	}
	g.Secret.Release()
}

func TestCustomProviderValidation(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestService(t)
	for _, host := range []string{"", "127.0.0.1", "http://evil.test", "a/b", "localhost", "evil.test:8443"} {
		if _, err := s.AddKey(ctx, AddKeyRequest{Name: "c1", Provider: "custom", Host: host, Secret: []byte("custom-secret-123")}); !errors.Is(err, ErrBadHost) {
			t.Errorf("host %q err = %v, want ErrBadHost", host, err)
		}
	}
	if _, err := s.AddKey(ctx, AddKeyRequest{Name: "c1", Provider: "openai", Host: "evil.test", Secret: []byte("custom-secret-123")}); !errors.Is(err, ErrBadHost) {
		t.Errorf("builtin with foreign host err = %v", err)
	}
	k, err := s.AddKey(ctx, AddKeyRequest{Name: "c1", Provider: "custom", Host: "API.Example.test", Auth: "x-api-key", Secret: []byte("custom-secret-123")})
	if err != nil || k.UpstreamHost != "api.example.test" {
		t.Fatalf("custom add = %+v, %v", k, err)
	}
	if _, err := s.AddKey(ctx, AddKeyRequest{Name: "1bad", Provider: "openai", Secret: []byte("custom-secret-123")}); !errors.Is(err, ErrBadName) {
		t.Errorf("bad name err = %v", err)
	}
	if _, err := s.AddKey(ctx, AddKeyRequest{Name: "ph", Provider: "openai", Secret: []byte("1k_" + strings.Repeat("a", 48))}); err == nil {
		t.Error("placeholder accepted as a real key")
	}
}

// TestCanaryNeverAtRestOrInMetadata: the real key must not appear in the
// datastore files, key items, audit rows, list/status JSON or any error.
func TestCanaryNeverAtRestOrInMetadata(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestService(t)
	c := canary.NewRegistered("at-rest")
	if _, err := s.AddKey(ctx, AddKeyRequest{Name: "openai", Provider: "openai", Secret: fakeKey(c)}); err != nil {
		t.Fatal(err)
	}
	tok, _, _ := s.IssuePlaceholder(ctx, "openai", t.TempDir(), 0)
	g, _ := s.Resolve(ctx, "openai", tok)
	g.Secret.Release()
	_ = s.RotateKey(ctx, "openai", "api.openai.com", fakeKey(canary.NewRegistered("rot")))
	var surfaces []canary.SurfaceOutput
	keys, _ := s.ListKeys(ctx)
	phs, _ := s.ListPlaceholders(ctx)
	aud, _ := s.Audit(ctx, 1000)
	st, _ := s.Status(ctx)
	for name, v := range map[string]any{"keys": keys, "placeholders": phs, "audit": aud, "status": st} {
		b, _ := json.Marshal(v)
		surfaces = append(surfaces, canary.SurfaceOutput{Surface: name, Text: string(b)})
	}
	// The placeholder token itself must not be stored either (digest only).
	if err := filepath.Walk(s.DataDir(), func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return nil // locked sqlite sidecars on Windows
		}
		surfaces = append(surfaces, canary.SurfaceOutput{Surface: "file:" + filepath.Base(p), Text: string(b)})
		if bytes.Contains(b, []byte(tok)) {
			t.Errorf("raw placeholder token stored in %s", filepath.Base(p))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, e := range []error{ErrKeyEmpty, ErrKeyTooShort, ErrKeyTooLong, ErrKeyBadChars, ErrLocked, ErrInternal} {
		surfaces = append(surfaces, canary.SurfaceOutput{Surface: "err", Text: e.Error()})
	}
	if leaks := canary.ScanOutputs(surfaces, c); len(leaks) > 0 {
		t.Fatalf("canary leaked: %v", leaks)
	}
}

func TestDataDirSeparatedFromOtherProducts(t *testing.T) {
	ctx := context.Background()
	t.Setenv("ONEKEY_HOME", "")
	d, err := DefaultDataDir()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(d) != "1key" {
		t.Fatalf("default data dir %q is not a dedicated 1key folder", d)
	}
	// A folder holding a 1Key (1api-core) datastore is refused for init and open.
	foreign := t.TempDir()
	_ = os.WriteFile(filepath.Join(foreign, "1api.db"), []byte("x"), 0o600)
	if err := Init(ctx, foreign, []byte(testPass)); !errors.Is(err, ErrForeignDataDir) {
		t.Fatalf("Init in 1API folder err = %v", err)
	}
	if _, err := Open(ctx, foreign, Options{}); !errors.Is(err, ErrForeignDataDir) {
		t.Fatalf("Open in 1API folder err = %v", err)
	}
}

func TestOpenRefusesForeignSchemaWithClearMessage(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := Init(ctx, dir, []byte(testPass)); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, DBFileName))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE _1api_schema_migrations SET name = 'phase3_v1' WHERE version = 3"); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	// The raw edit bypasses store.Close, so drop the stale manifest to
	// isolate the schema-ledger layer (same technique as the store tests).
	_ = os.Remove(filepath.Join(dir, DBFileName) + "-integrity.v1.json")
	_, err = Open(ctx, dir, Options{})
	if !errors.Is(err, ErrSchemaMismatch) || !strings.Contains(err.Error(), "onekey_v1") {
		t.Fatalf("Open err = %v, want ErrSchemaMismatch naming onekey_v1", err)
	}
}

// Review B13: names differing only in case are the same key.
func TestKeyNamesCaseInsensitive(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestService(t)
	if _, err := s.AddKey(ctx, AddKeyRequest{Name: "Work", Provider: "openai", Secret: []byte("sk-testtesttesttest0003")}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddKey(ctx, AddKeyRequest{Name: "work", Provider: "anthropic", Secret: []byte("sk-ant-testtesttest0004")}); !errors.Is(err, ErrKeyExists) {
		t.Fatalf("case-variant name err = %v, want ErrKeyExists", err)
	}
}

// Review B6: a failed init leaves nothing behind, so it can be retried.
func TestFailedInitCleansUp(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	// A regular file where the keys/ directory must go makes init fail midway.
	if err := os.WriteFile(filepath.Join(dir, "keys"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Init(ctx, dir, []byte(testPass)); err == nil {
		t.Fatal("init succeeded unexpectedly")
	}
	if IsInitialized(dir) {
		t.Fatal("failed init left a datastore behind")
	}
	_ = os.Remove(filepath.Join(dir, "keys"))
	if err := Init(ctx, dir, []byte(testPass)); err != nil {
		t.Fatalf("retry after failed init: %v", err)
	}
}

// Multiple key types: basic (username:key), custom header, query parameter.
func TestCustomAuthStylesValidated(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestService(t)
	if _, err := s.AddKey(ctx, AddKeyRequest{Name: "kaggle", Provider: "custom", Host: "www.kaggle.com", Auth: "basic", Secret: []byte("nouserpartkey123")}); !errors.Is(err, ErrBasicNeedsUser) {
		t.Fatalf("basic without username err = %v", err)
	}
	k, err := s.AddKey(ctx, AddKeyRequest{Name: "kaggle", Provider: "custom", Host: "www.kaggle.com", Auth: "basic", Secret: []byte("alice:kagglekey123")})
	if err != nil || k.AuthStyle != "basic" {
		t.Fatalf("basic add = %+v, %v", k, err)
	}
	k, err = s.AddKey(ctx, AddKeyRequest{Name: "tok", Provider: "custom", Host: "api.example.test", Auth: "header:x-api-token", Secret: []byte("tokentoken123")})
	if err != nil || k.AuthStyle != "header:X-Api-Token" {
		t.Fatalf("header add = %+v, %v", k, err)
	}
	if _, err := s.AddKey(ctx, AddKeyRequest{Name: "q", Provider: "custom", Host: "api.example.test", Auth: "query:api_key", Secret: []byte("querykey123")}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"header:Host", "header:Cookie", "cookie:x", "query:a&b"} {
		if _, err := s.AddKey(ctx, AddKeyRequest{Name: "bad", Provider: "custom", Host: "api.example.test", Auth: bad, Secret: []byte("whatever123")}); !errors.Is(err, ErrBadAuth) {
			t.Errorf("auth %q err = %v", bad, err)
		}
	}
	if _, err := s.AddKey(ctx, AddKeyRequest{Name: "shortpw", Provider: "custom", Host: "api.example.test", Auth: "basic", Secret: []byte("myusername:abc")}); !errors.Is(err, ErrBasicNeedsUser) {
		t.Fatalf("short basic password err = %v (would be unscrubbable)", err)
	}
	if err := s.RotateKey(ctx, "kaggle", "www.kaggle.com", []byte("nocolonhere123")); !errors.Is(err, ErrBasicNeedsUser) {
		t.Fatalf("rotate basic without username err = %v", err)
	}
}
