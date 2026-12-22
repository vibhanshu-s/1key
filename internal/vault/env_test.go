package vault

// Shared vault crypto-core test environment and hooks (no production
// code). Uses the real SQLite store at temp dirs with the in-memory test KEK
// provider.

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"1api.local/core/internal/keyprovider"
	"1api.local/core/internal/store"
)

type testClock struct {
	t time.Time
}

func (c *testClock) now() time.Time          { return c.t }
func (c *testClock) advance(d time.Duration) { c.t = c.t.Add(d) }

func noopHook(context.Context, *sql.Tx) error { return nil }

func failingHook(context.Context, *sql.Tx) error {
	return errors.New("injected audit hook failure — CANARY-HOOK-TEXT")
}

type hookRecorder struct {
	calls int
	fn    func(ctx context.Context, tx *sql.Tx) error
}

func (h *hookRecorder) hook(ctx context.Context, tx *sql.Tx) error {
	h.calls++
	if h.fn != nil {
		return h.fn(ctx, tx)
	}
	return nil
}

type vaultEnv struct {
	t          *testing.T
	ctx        context.Context
	dir        string
	dbPath     string
	st         *store.Store
	provider   *memKEKProvider
	core       *Core
	clock      *testClock
	kekInfo    keyprovider.KEKInfo
	providerID string
}

func defaultProviderRecord() ProviderRecord {
	return ProviderRecord{
		ProviderID:   "prov-openai",
		ProviderName: "OpenAI",
		AdapterID:    "openai",
		BaseURL:      "https://api.openai.invalid/v1",
		AuthScheme:   "bearer",
		MetadataJSON: `{"region":"us","tier":1}`,
	}
}

func newVaultEnvWithProvider(t *testing.T, kind keyprovider.ProviderKind) *vaultEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "1api.db")
	if err := store.Init(ctx, store.Config{Path: dbPath, BusyTimeout: time.Second}); err != nil {
		t.Fatalf("store.Init: %v", err)
	}
	st, err := store.Open(ctx, store.Config{Path: dbPath, BusyTimeout: time.Second})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	clock := &testClock{t: time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)}
	provider := newMemKEKProvider(kind)
	core, err := NewCore(ctx, st, provider, CoreOptions{Now: clock.now})
	if err != nil {
		t.Fatalf("NewCore: %v", err)
	}
	t.Cleanup(func() { _ = core.Close() })
	info, err := provider.CreateKEK(ctx, 1)
	if err != nil {
		t.Fatalf("provider.CreateKEK: %v", err)
	}
	if _, err := core.InitializeKEKMeta(ctx, info, noopHook); err != nil {
		t.Fatalf("InitializeKEKMeta: %v", err)
	}
	if _, err := core.Unlock(ctx); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	rec := defaultProviderRecord()
	if _, err := core.PutProvider(ctx, rec, noopHook); err != nil {
		t.Fatalf("PutProvider: %v", err)
	}
	return &vaultEnv{
		t:          t,
		ctx:        ctx,
		dir:        dir,
		dbPath:     dbPath,
		st:         st,
		provider:   provider,
		core:       core,
		clock:      clock,
		kekInfo:    info,
		providerID: rec.ProviderID,
	}
}

func newVaultEnv(t *testing.T) *vaultEnv {
	return newVaultEnvWithProvider(t, keyprovider.KindPassphrase)
}

func (e *vaultEnv) importSecret(secret []byte, label string) CredentialMetadata {
	e.t.Helper()
	e.clock.advance(time.Second)
	meta, err := e.core.ImportCredential(e.ctx, ImportRequest{
		Actor:      "actor-1",
		Purpose:    "vault-test",
		ScopeOrg:   ScopeOrgLocal,
		ProviderID: e.providerID,
		Label:      label,
		Secret:     secret,
	}, noopHook)
	if err != nil {
		e.t.Fatalf("ImportCredential: %v", err)
	}
	return meta
}

func (e *vaultEnv) decryptReq(credentialID string) DecryptRequest {
	return DecryptRequest{
		Actor:        "actor-1",
		Purpose:      "vault-test",
		ScopeOrg:     ScopeOrgLocal,
		CredentialID: credentialID,
	}
}

func (e *vaultEnv) decryptSecret(credentialID string) []byte {
	e.t.Helper()
	hook := &hookRecorder{}
	outcome, use, err := e.core.DecryptForUse(e.ctx, e.decryptReq(credentialID), hook.hook)
	if err != nil {
		e.t.Fatalf("DecryptForUse: %v", err)
	}
	if hook.calls != 1 {
		e.t.Fatalf("audit hook calls = %d, want 1", hook.calls)
	}
	if use == nil {
		e.t.Fatal("DecryptForUse returned nil use handle")
	}
	if outcome.Outcome != OutcomeAllowed || outcome.ReasonCode != "" {
		e.t.Fatalf("outcome = %+v, want allowed", outcome)
	}
	var got []byte
	if err := use.Use(func(secret []byte) error {
		got = append([]byte(nil), secret...)
		return nil
	}); err != nil {
		e.t.Fatalf("use.Use: %v", err)
	}
	return got
}

func (e *vaultEnv) execSQL(query string, args ...any) {
	e.t.Helper()
	if err := e.st.WriteTx(e.ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(e.ctx, query, args...)
		return err
	}); err != nil {
		e.t.Fatalf("exec %q: %v", query, err)
	}
}

func (e *vaultEnv) queryInt(query string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.st.WriteTx(e.ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(e.ctx, query, args...).Scan(&n)
	}); err != nil {
		e.t.Fatalf("query %q: %v", query, err)
	}
	return n
}

func (e *vaultEnv) queryString(query string, args ...any) string {
	e.t.Helper()
	var s string
	if err := e.st.WriteTx(e.ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(e.ctx, query, args...).Scan(&s)
	}); err != nil {
		e.t.Fatalf("query %q: %v", query, err)
	}
	return s
}

func (e *vaultEnv) queryBlob(query string, args ...any) []byte {
	e.t.Helper()
	var b []byte
	if err := e.st.WriteTx(e.ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(e.ctx, query, args...).Scan(&b)
	}); err != nil {
		e.t.Fatalf("query %q: %v", query, err)
	}
	return append([]byte(nil), b...)
}

// decryptRetiredVersion decrypts a retained (non-active) version using the
// internal version/DEK path to assert old versions remain decryptable.
func (e *vaultEnv) decryptRetiredVersion(credentialID string, version uint32) []byte {
	e.t.Helper()
	var plaintext []byte
	if err := e.core.readTx(e.ctx, func(ctx context.Context, tx *sql.Tx) error {
		meta, err := loadKEKMetaTx(ctx, tx)
		if err != nil {
			return err
		}
		row, found, err := loadVersionRowTx(ctx, tx, credentialID, version)
		if err != nil {
			return err
		}
		if !found {
			return ErrVersionNotActive
		}
		p, _, err := e.core.decryptVersionRecord(ctx, meta, row)
		if err != nil {
			return err
		}
		plaintext = p
		return nil
	}); err != nil {
		e.t.Fatalf("decryptRetiredVersion(%d): %v", version, err)
	}
	return plaintext
}

// scanDirForBytes returns any file in dir whose bytes contain needle.
func scanDirForBytes(t *testing.T, dir string, needle []byte) []string {
	t.Helper()
	var hits []string
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		for i := 0; i+len(needle) <= len(data); i++ {
			if string(data[i:i+len(needle)]) == string(needle) {
				hits = append(hits, path)
				break
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", dir, err)
	}
	return hits
}
