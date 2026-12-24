package onekey

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// The 1Key tables as 1Key made them in the first hours of 2026-12-18.
const (
	keysFirst = `CREATE TABLE onekey_keys (
		name TEXT PRIMARY KEY CHECK (length(name) BETWEEN 1 AND 40),
		credential_id TEXT NOT NULL UNIQUE,
		provider TEXT NOT NULL CHECK (provider IN ('openai','anthropic','gemini','openrouter','custom')),
		upstream_host TEXT NOT NULL CHECK (length(upstream_host) BETWEEN 1 AND 253),
		auth_style TEXT NOT NULL CHECK (auth_style IN ('bearer','x-api-key','x-goog-api-key')),
		status TEXT NOT NULL CHECK (status IN ('active','revoked')),
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	)`
	keysSecond = `CREATE TABLE onekey_keys (
		name TEXT PRIMARY KEY COLLATE NOCASE CHECK (length(name) BETWEEN 1 AND 40),
		credential_id TEXT NOT NULL UNIQUE,
		provider TEXT NOT NULL CHECK (provider IN ('openai','anthropic','gemini','openrouter','custom')),
		upstream_host TEXT NOT NULL CHECK (length(upstream_host) BETWEEN 1 AND 253),
		auth_style TEXT NOT NULL CHECK (auth_style IN ('bearer','x-api-key','x-goog-api-key')),
		status TEXT NOT NULL CHECK (status IN ('active','revoked')),
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	)`
	placeholdersFirst = `CREATE TABLE onekey_placeholders (
		id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
		token_sha256 TEXT NOT NULL UNIQUE CHECK (length(token_sha256) = 64),
		token_hint TEXT NOT NULL CHECK (length(token_hint) <= 16),
		key_name TEXT NOT NULL REFERENCES onekey_keys(name) ON DELETE CASCADE,
		project TEXT NOT NULL CHECK (length(project) BETWEEN 1 AND 4096),
		created_at TEXT NOT NULL,
		expires_at TEXT,
		revoked_at TEXT
	)`
	placeholdersSecond = `CREATE TABLE onekey_placeholders (
		id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
		token_sha256 TEXT NOT NULL UNIQUE CHECK (length(token_sha256) = 64),
		token_hint TEXT NOT NULL CHECK (length(token_hint) <= 16),
		key_name TEXT NOT NULL COLLATE NOCASE REFERENCES onekey_keys(name) ON DELETE CASCADE,
		project TEXT NOT NULL CHECK (length(project) BETWEEN 1 AND 4096),
		created_at TEXT NOT NULL,
		expires_at TEXT,
		revoked_at TEXT
	)`
)

// oldVault is an open 1Key with two API keys and one virtual key, in tables
// of an earlier form.
func oldVault(t *testing.T, keys, placeholders string, more ...string) *Service {
	t.Helper()
	ctx := context.Background()
	s, _ := newTestService(t)
	for _, n := range []string{"openai", "gone"} {
		if _, err := s.AddKey(ctx, AddKeyRequest{Name: n, Provider: "openai", Secret: []byte("sk-FAKE-0123456789")}); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := s.IssuePlaceholder(ctx, "openai", t.TempDir(), 0); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeKey(ctx, "gone"); err != nil {
		t.Fatal(err)
	}
	if err := s.st.WriteTx(ctx, func(tx *sql.Tx) error {
		for _, q := range append([]string{
			`CREATE TABLE k AS SELECT * FROM onekey_keys`, `CREATE TABLE p AS SELECT * FROM onekey_placeholders`,
			`DROP TABLE onekey_placeholders`, `DROP TABLE onekey_keys`, keys, placeholders,
			`CREATE INDEX onekey_placeholders_key ON onekey_placeholders(key_name)`,
			`INSERT INTO onekey_keys SELECT * FROM k`, `INSERT INTO onekey_placeholders SELECT * FROM p`, `DROP TABLE k`, `DROP TABLE p`,
		}, more...) {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return s
}

func tableSQL(t *testing.T, s *Service) (out string) {
	t.Helper()
	if err := s.st.WriteTx(context.Background(), func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT group_concat(name || ' ' || COALESCE(sql,''), char(10)) FROM (SELECT * FROM sqlite_schema ORDER BY name)`).Scan(&out)
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// Website logins could never be saved in a 1Key first set up in the early
// hours of 2026-12-18: "1Key hit an internal error", every time.
func TestOldTablesAreUpgraded(t *testing.T) {
	ctx := context.Background()
	fresh, _ := newTestService(t)
	want := tableSQL(t, fresh)
	for name, form := range map[string][2]string{"first": {keysFirst, placeholdersFirst}, "second": {keysSecond, placeholdersSecond}} {
		t.Run(name, func(t *testing.T) {
			s := oldVault(t, form[0], form[1])
			s.Lock()
			if tableSQL(t, s) == want {
				t.Fatal("the test made no old tables")
			}
			if err := s.Unlock(ctx, []byte(testPass)); err != nil {
				t.Fatal(err)
			}
			if got := tableSQL(t, s); got != want {
				t.Fatalf("tables after the upgrade:\n%s", got)
			}
			// Everything that was there still is, and the key still opens.
			ks, err := s.ListKeys(ctx)
			if err != nil || len(ks) != 2 {
				t.Fatalf("%v %v", ks, err)
			}
			for _, k := range ks {
				if want := map[string]string{"openai": "active", "gone": "revoked"}[k.Name]; k.Status != want {
					t.Errorf("%s is %q", k.Name, k.Status)
				}
			}
			var n int
			if err := s.st.WriteTx(ctx, func(tx *sql.Tx) error {
				return tx.QueryRow(`SELECT count(*) FROM onekey_placeholders WHERE key_name = 'OpenAI'`).Scan(&n)
			}); err != nil || n != 1 {
				t.Errorf("virtual keys: %d %v", n, err)
			}
			s.mu.Lock()
			_, use, err := s.openKey(ctx, s.ukd, "openai", map[string]any{}, func() bool { return true })
			s.mu.Unlock()
			if err != nil {
				t.Fatalf("the old key does not open: %v", err)
			}
			use.Release()
			if _, err := s.AddLogin(ctx, "leetcode", "https://leetcode.example.test/accounts/login/", LoginInput{Username: "me", Password: "FAKE-password"}); err != nil {
				t.Fatalf("saving a login: %v", err)
			}
			if _, err := s.AddKey(ctx, AddKeyRequest{Name: "pair", Provider: "custom", Host: "api.example.test", Auth: "basic", Secret: []byte("me:FAKE-0123456789")}); err != nil {
				t.Fatalf("saving username and key: %v", err)
			}
			if _, err := s.VerifyAudit(ctx); err != nil {
				t.Error(err)
			}
			// Only once.
			s.Lock()
			if err := s.Unlock(ctx, []byte(testPass)); err != nil {
				t.Fatal(err)
			}
			if ks, _ := s.ListKeys(ctx); len(ks) != 4 {
				t.Errorf("%d items after unlocking again", len(ks))
			}
		})
	}
}

// Where the upgrade is not possible 1Key opens as before and loses nothing.
func TestOldTablesThatCannotBeUpgraded(t *testing.T) {
	ctx := context.Background()
	s := oldVault(t, keysFirst, placeholdersFirst, `INSERT INTO onekey_keys SELECT 'OPENAI', 'cred-of-another', provider, upstream_host, auth_style, status, created_at, updated_at FROM onekey_keys WHERE name = 'openai'`)
	s.Lock()
	before := tableSQL(t, s)
	if err := s.Unlock(ctx, []byte(testPass)); err != nil {
		t.Fatal(err)
	}
	if ks, err := s.ListKeys(ctx); err != nil || len(ks) != 3 {
		t.Fatalf("%d items, %v", len(ks), err)
	}
	if tableSQL(t, s) != before {
		t.Error("changed halfway")
	}
}

// A foreign rule on an old table is reported, not quietly dropped with it.
func TestOldTablesWithForeignRule(t *testing.T) {
	s := oldVault(t, keysSecond, placeholdersSecond, `CREATE TRIGGER x AFTER INSERT ON onekey_keys BEGIN DELETE FROM onekey_keys; END`)
	s.Lock()
	if err := s.Unlock(context.Background(), []byte(testPass)); !errors.Is(err, ErrDatabaseChanged) {
		t.Fatalf("err = %v", err)
	}
}

// A backup made by an old 1Key brings the old tables along.
func TestBackupOfOldTables(t *testing.T) {
	ctx := context.Background()
	s := oldVault(t, keysSecond, placeholdersSecond)
	f, _, err := s.Backup(ctx, t.TempDir(), []byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Restore(ctx, filepath.Join(t.TempDir(), "new"), data, []byte(testPass), Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := r.AddLogin(ctx, "leetcode", "https://leetcode.example.test/", LoginInput{Username: "me", Password: "FAKE-password"}); err != nil {
		t.Fatal(err)
	}
}
