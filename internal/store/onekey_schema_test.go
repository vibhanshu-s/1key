package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
)

// TestOnekeySchemaV3TablesHaveNoSecretColumns checks the onekey_v1 tables
// exist after Init and carry no column that could hold a real key or a raw
// placeholder token (only the token digest and a short hint).
func TestOnekeySchemaV3TablesHaveNoSecretColumns(t *testing.T) {
	cfg, _ := schemaInitStore(t)
	s := vaultSchemaOpen(t, cfg)
	defer func() { _ = s.Close() }()
	for _, table := range []string{"onekey_keys", "onekey_placeholders"} {
		if n := queryInt(t, s, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?", table); n != 1 {
			t.Fatalf("table %s missing", table)
		}
		rows, err := s.db.Query("SELECT name FROM pragma_table_info(?)", table)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var col string
			if err := rows.Scan(&col); err != nil {
				t.Fatal(err)
			}
			lc := strings.ToLower(col)
			for _, bad := range []string{"secret", "api_key", "plaintext", "passphrase"} {
				if strings.Contains(lc, bad) {
					t.Errorf("%s.%s looks like a secret column", table, col)
				}
			}
			if lc == "token" {
				t.Errorf("%s stores a raw token column", table)
			}
		}
		_ = rows.Close()
	}
	// Placeholder digests must be exactly 64 hex chars (CHECK constraint).
	if _, err := s.db.Exec(`INSERT INTO onekey_keys VALUES ('k','c','openai','api.openai.com','bearer','active','t','t')`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO onekey_placeholders (id, token_sha256, token_hint, key_name, project, created_at) VALUES ('p','short','1k_x','k','/p','t')`); err == nil {
		t.Fatal("short token digest accepted")
	}
}

// TestOnekeyStoreRefusesForeignV3Migration: a store whose v3 ledger entry is
// another product's migration or any unknown name
// must fail closed at Open, never be treated as onekey_v1.
func TestOnekeyStoreRefusesForeignV3Migration(t *testing.T) {
	for _, name := range []string{"phase3_v1", "unknown_v3"} {
		t.Run(name, func(t *testing.T) {
			cfg, path := schemaInitStore(t)
			schemaMutate(t, path, func(db *sql.DB) {
				schemaExec(t, db, "UPDATE _1api_schema_migrations SET name = ? WHERE version = 3", name)
			})
			s, err := Open(context.Background(), cfg)
			if err == nil {
				_ = s.Close()
				t.Fatalf("Open accepted a store whose v3 migration is %q", name)
			}
			if !errors.Is(err, ErrStoreSchemaInvalid) {
				t.Fatalf("Open err = %v, want ErrStoreSchemaInvalid", err)
			}
		})
	}
}
