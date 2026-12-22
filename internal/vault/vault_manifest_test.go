package vault

// A store that is migrated, closed and opened again passes its own check.

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"1api.local/core/internal/audit"
	"1api.local/core/internal/store"
)

func TestMigrationRefreshesIntegrityManifest(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "1api.db")
	cfg := store.Config{Path: dbPath, BusyTimeout: time.Second}

	// Init creates the store and its initial manifest at the latest
	// schema (v2 in this build).
	if err := store.Init(ctx, cfg); err != nil {
		t.Fatalf("store.Init: %v", err)
	}

	// Put the store into an older v1 state (schema_version=1, no vault_v1
	// ledger/tables) using a raw connection to emulate a pre-store that
	// has not yet run the explicit v2 migration.
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	raw.SetMaxOpenConns(1)
	for _, stmt := range []string{
		"DROP TABLE IF EXISTS onekey_placeholders",
		"DROP TABLE IF EXISTS onekey_keys",
		"DROP TABLE IF EXISTS vault_upstream_revocations",
		"DROP TABLE IF EXISTS vault_credential_versions",
		"DROP TABLE IF EXISTS vault_credentials",
		"DROP TABLE IF EXISTS vault_providers",
		"DROP TABLE IF EXISTS vault_kek_meta",
		"UPDATE _1api_store_meta SET schema_version = 1 WHERE id = 1",
		"DELETE FROM _1api_schema_migrations WHERE version > 1",
	} {
		if _, err := raw.ExecContext(ctx, stmt); err != nil {
			_ = raw.Close()
			t.Fatalf("raw setup %q: %v", stmt, err)
		}
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw sqlite: %v", err)
	}
	// The change went past store.Close, so its check file is out of date. A
	// store without one may be migrated.
	manifestPath := dbPath + "-integrity.v1.json"
	if err := os.Remove(manifestPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("remove stale manifest: %v", err)
	}

	// Migrate writes a new check file for the migrated database.
	if err := store.Migrate(ctx, cfg); err != nil {
		t.Fatalf("store.Migrate(v2): %v", err)
	}

	// Open the migrated store, apply the separate audit schema, then Close
	// (clean close refreshes the manifest over the audit schema changes).
	st, err := store.Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open after Migrate(v2): %v", err)
	}
	if got := st.SchemaVersion(); got != store.CurrentSchemaVersion {
		_ = st.Close()
		t.Fatalf("schema version after Migrate = %d, want %d", got, store.CurrentSchemaVersion)
	}
	if got := st.IntegrityManifestStatus().State; got != store.IntegrityManifestVerified {
		_ = st.Close()
		t.Fatalf("manifest state after Migrate(v2)+Open = %s, want verified", got)
	}
	if err := audit.Migrate(ctx, st); err != nil {
		_ = st.Close()
		t.Fatalf("audit.Migrate: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close after audit.Migrate: %v", err)
	}

	// Close -> Open must verify the refreshed manifest (not
	// ErrStoreIntegrityMismatch) and expose both vault and audit schemas.
	st2, err := store.Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open after Migrate(v2)+audit.Migrate+Close: %v", err)
	}
	defer func() { _ = st2.Close() }()
	if got := st2.IntegrityManifestStatus().State; got != store.IntegrityManifestVerified {
		t.Fatalf("manifest state after Close+Open = %s, want verified", got)
	}
	if err := st2.WriteTx(ctx, func(tx *sql.Tx) error {
		for _, table := range []string{
			"vault_kek_meta", "vault_providers", "vault_credentials",
			"vault_credential_versions", "vault_upstream_revocations",
			"audit_schema_meta", "audit_log",
		} {
			var count int
			if err := tx.QueryRowContext(ctx,
				"SELECT count(*) FROM sqlite_master WHERE type='table' AND name = ?", table).Scan(&count); err != nil {
				return err
			}
			if count != 1 {
				t.Errorf("table %s missing after Migrate(v2)+audit.Migrate+Close+Open", table)
			}
		}
		var ledger int
		if err := tx.QueryRowContext(ctx,
			"SELECT count(*) FROM _1api_schema_migrations WHERE version = 2 AND name = 'vault_v1'").Scan(&ledger); err != nil {
			return err
		}
		if ledger != 1 {
			t.Errorf("vault_v1 migration ledger row missing: count=%d", ledger)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify schema tables: %v", err)
	}
}
