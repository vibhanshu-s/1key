package store

// vault schema migration tests: tables/indexes/triggers, explicit
// migrate, atomic rollback, CHECK/FK/trigger enforcement, no plaintext
// secret columns and foreign_keys=ON.

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
)

func vaultSchemaOpen(t *testing.T, cfg Config) *Store {
	t.Helper()
	s, err := Open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return s
}

func vaultSchemaColumns(t *testing.T, s *Store, table string) []string {
	t.Helper()
	var cols []string
	if err := s.WriteTx(context.Background(), func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(context.Background(), "PRAGMA table_info("+table+")")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var cid, notNull, pk int
			var name, typ string
			var dflt sql.NullString
			if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
				return err
			}
			cols = append(cols, name)
		}
		return rows.Err()
	}); err != nil {
		t.Fatalf("table_info(%s): %v", table, err)
	}
	return cols
}

func vaultSchemaForeignKeyCheck(t *testing.T, s *Store) int {
	t.Helper()
	var n int
	if err := s.WriteTx(context.Background(), func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(context.Background(), "PRAGMA foreign_key_check")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			n++
		}
		return rows.Err()
	}); err != nil {
		t.Fatalf("PRAGMA foreign_key_check: %v", err)
	}
	return n
}

func vaultSchemaCatalogCount(t *testing.T, s *Store, typ, name string) int {
	t.Helper()
	var n int
	if err := s.WriteTx(context.Background(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(context.Background(),
			"SELECT count(*) FROM sqlite_master WHERE type = ? AND name = ?", typ, name).Scan(&n)
	}); err != nil {
		t.Fatalf("catalog count %s %s: %v", typ, name, err)
	}
	return n
}

func vaultSchemaDowngradeToV1(t *testing.T, path string) {
	t.Helper()
	db := schemaRawDB(t, path)
	for _, stmt := range []string{
		"DROP TABLE IF EXISTS vault_upstream_revocations",
		"DROP TABLE IF EXISTS vault_credential_versions",
		"DROP TABLE IF EXISTS vault_credentials",
		"DROP TABLE IF EXISTS onekey_placeholders",
		"DROP TABLE IF EXISTS onekey_keys",
		"DROP TABLE IF EXISTS vault_providers",
		"DROP TABLE IF EXISTS vault_kek_meta",
		"UPDATE _1api_store_meta SET schema_version = 1 WHERE id = 1",
		"DELETE FROM _1api_schema_migrations WHERE version > 1",
	} {
		schemaExec(t, db, stmt)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close raw db: %v", err)
	}
	// Raw SQLite mutation bypassed store.Close, so the manifest sidecar is
	// stale; remove it so these tests exercise schema validation/migration
	// semantics (the manifest path is covered by TestMigrationRefreshesIntegrityManifest).
	t051RemoveManifest(t, path)
}

func TestVaultSchemaMigrationV2CreatesTablesAndVersion(t *testing.T) {
	cfg, path := schemaInitStore(t)
	if formatVersion, schemaVersion := schemaVersionRow(t, path); formatVersion != storeFormatVersion || schemaVersion != CurrentSchemaVersion {
		t.Fatalf("schema metadata = (%d,%d), want (%d,%d)", formatVersion, schemaVersion, storeFormatVersion, CurrentSchemaVersion)
	}
	count, versions, names := schemaLedgerRows(t, path)
	if count != 3 || len(versions) != 3 || versions[0] != 1 || versions[1] != 2 || versions[2] != 3 ||
		names[0] != "base" || names[1] != "vault_v1" || names[2] != "onekey_v1" {
		t.Fatalf("ledger = count=%d versions=%v names=%v, want base,vault_v1,onekey_v1", count, versions, names)
	}
	s := vaultSchemaOpen(t, cfg)
	defer func() { _ = s.Close() }()
	if got := s.SchemaVersion(); got != CurrentSchemaVersion {
		t.Fatalf("SchemaVersion() = %d, want %d", got, CurrentSchemaVersion)
	}
	if got := queryInt(t, s, "PRAGMA foreign_keys"); got != 1 {
		t.Fatalf("PRAGMA foreign_keys = %d, want 1", got)
	}
	if n := vaultSchemaForeignKeyCheck(t, s); n != 0 {
		t.Fatalf("PRAGMA foreign_key_check returned %d rows, want 0", n)
	}
	for _, table := range []string{"vault_kek_meta", "vault_providers", "vault_credentials", "vault_credential_versions", "vault_upstream_revocations"} {
		if got := vaultSchemaCatalogCount(t, s, "table", table); got != 1 {
			t.Errorf("table %s missing (count=%d)", table, got)
		}
	}
	if got := vaultSchemaCatalogCount(t, s, "index", "vault_credential_versions_one_active"); got != 1 {
		t.Errorf("partial unique active-version index missing")
	}
	for _, trigger := range []string{
		"vault_credentials_active_version_insert",
		"vault_credentials_active_version_update",
		"vault_credential_versions_active_pointer",
		"vault_credential_versions_provider_matches",
		"vault_upstream_revocations_no_update",
		"vault_upstream_revocations_no_delete",
	} {
		if got := vaultSchemaCatalogCount(t, s, "trigger", trigger); got != 1 {
			t.Errorf("trigger %s missing (count=%d)", trigger, got)
		}
	}

	// Exact column sets: no plaintext secret/KEK/DEK/passphrase column exists.
	expected := map[string][]string{
		"vault_kek_meta": {"id", "kek_version", "provider_kind", "protection_level", "algorithm_id", "created_at", "updated_at"},
		"vault_providers": {
			"provider_id", "provider_name", "adapter_id", "base_url", "auth_scheme",
			"metadata_json", "metadata_digest", "created_at", "updated_at",
		},
		"vault_credentials": {"credential_id", "provider_id", "label", "status", "active_version", "created_at", "updated_at"},
		"vault_credential_versions": {
			"credential_id", "version", "status", "provider_id", "provider_name", "adapter_id",
			"auth_scheme", "provider_metadata_digest", "secret_algorithm_id", "secret_nonce",
			"ciphertext", "ciphertext_sha256", "dek_wrap_algorithm_id", "kek_version",
			"dek_wrap_nonce", "wrapped_dek", "created_at", "activated_at", "retired_at",
			"revoked_at", "purged_at",
		},
		"vault_upstream_revocations": {
			"id", "credential_id", "version", "provider_id", "attempt_state",
			"requested_at", "requested_by", "confirmed_at", "confirmation_reference",
		},
	}
	for table, wantCols := range expected {
		cols := vaultSchemaColumns(t, s, table)
		if len(cols) != len(wantCols) {
			t.Errorf("%s has %d columns %v, want %d", table, len(cols), cols, len(wantCols))
			continue
		}
		for i := range wantCols {
			if cols[i] != wantCols[i] {
				t.Errorf("%s column[%d] = %q, want %q (all=%v)", table, i, cols[i], wantCols[i], cols)
			}
		}
	}
}

func TestVaultSchemaMigrationV2RequiresExplicitMigrate(t *testing.T) {
	ctx := context.Background()
	cfg, path := schemaInitStore(t)
	s := vaultSchemaOpen(t, cfg)
	if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "CREATE TABLE vault_pre(id INTEGER PRIMARY KEY, value TEXT NOT NULL)"); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO vault_pre(id, value) VALUES (1, 'keep-me')")
		return err
	}); err != nil {
		_ = s.Close()
		t.Fatalf("seed preexisting row: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	vaultSchemaDowngradeToV1(t, path)
	if _, v := schemaVersionRow(t, path); v != 1 {
		t.Fatalf("downgraded schema_version = %d, want 1", v)
	}
	s2, err := Open(ctx, cfg)
	if err == nil {
		_ = s2.Close()
		t.Fatal("Open succeeded on v1 store; want ErrStoreSchemaMigrationRequired")
	}
	if !errors.Is(err, ErrStoreSchemaMigrationRequired) {
		t.Fatalf("Open v1 error = %v, want ErrStoreSchemaMigrationRequired", err)
	}
	schemaAssertSafeError(t, err, filepath.Base(path))

	if err := Migrate(ctx, cfg); err != nil {
		t.Fatalf("Migrate v1->v2: %v", err)
	}
	if _, v := schemaVersionRow(t, path); v != CurrentSchemaVersion {
		t.Fatalf("schema_version after Migrate = %d, want %d", v, CurrentSchemaVersion)
	}
	count, versions, names := schemaLedgerRows(t, path)
	if count != 3 || versions[1] != 2 || versions[2] != 3 || names[1] != "vault_v1" || names[2] != "onekey_v1" {
		t.Fatalf("ledger after Migrate = count=%d versions=%v names=%v, want base,vault_v1,onekey_v1", count, versions, names)
	}

	// Idempotent second migrate must not rewrite applied_at or ledger rows.
	db := schemaRawDB(t, path)
	var appliedBefore string
	if err := db.QueryRow("SELECT applied_at FROM _1api_schema_migrations WHERE version = 2").Scan(&appliedBefore); err != nil {
		t.Fatalf("read applied_at: %v", err)
	}
	_ = db.Close()
	if err := Migrate(ctx, cfg); err != nil {
		t.Fatalf("idempotent Migrate: %v", err)
	}
	db = schemaRawDB(t, path)
	var appliedAfter string
	if err := db.QueryRow("SELECT applied_at FROM _1api_schema_migrations WHERE version = 2").Scan(&appliedAfter); err != nil {
		t.Fatalf("read applied_at after idempotent migrate: %v", err)
	}
	_ = db.Close()
	if appliedBefore != appliedAfter {
		t.Fatalf("idempotent Migrate rewrote applied_at: before=%q after=%q", appliedBefore, appliedAfter)
	}

	s3 := vaultSchemaOpen(t, cfg)
	defer func() { _ = s3.Close() }()
	for _, table := range []string{"vault_kek_meta", "vault_providers", "vault_credentials", "vault_credential_versions", "vault_upstream_revocations"} {
		if got := vaultSchemaCatalogCount(t, s3, "table", table); got != 1 {
			t.Errorf("table %s missing after Migrate", table)
		}
	}
	if got := queryInt(t, s3, "SELECT count(*) FROM vault_pre WHERE value = 'keep-me'"); got != 1 {
		t.Fatalf("preexisting data lost during migration")
	}
	if got := queryInt(t, s3, "PRAGMA foreign_keys"); got != 1 {
		t.Fatalf("PRAGMA foreign_keys = %d, want 1", got)
	}
	if n := vaultSchemaForeignKeyCheck(t, s3); n != 0 {
		t.Fatalf("foreign_key_check after migration = %d rows", n)
	}
	if got := s3.IntegrityManifestStatus().State; got != IntegrityManifestVerified {
		t.Fatalf("manifest state after Migrate+Open = %s, want verified", got)
	}
}

func TestVaultSchemaMigrationV2RollbackOnInjectedFailure(t *testing.T) {
	ctx := context.Background()
	cfg, path := schemaInitStore(t)
	vaultSchemaDowngradeToV1(t, path)

	db := schemaRawDB(t, path)
	schemaExec(t, db, "CREATE TABLE pre_vault(id INTEGER PRIMARY KEY, value TEXT NOT NULL)")
	schemaExec(t, db, "INSERT INTO pre_vault(id, value) VALUES (1, 'preserved')")

	failing := []Migration{
		{Version: 1, Name: "base", Apply: migrateBase},
		{Version: 2, Name: "vault_v1", Apply: func(ctx context.Context, tx *sql.Tx) error {
			if err := migrateVaultV1(ctx, tx); err != nil {
				return err
			}
			return errors.New("injected vault_v1 failure")
		}},
	}
	err := migrateDatabase(ctx, db, failing)
	if !errors.Is(err, ErrStoreMigrationFailed) {
		t.Fatalf("migrateDatabase injected failure = %v, want ErrStoreMigrationFailed", err)
	}
	schemaAssertSafeError(t, err, "")
	var version int64
	if qerr := db.QueryRow("SELECT schema_version FROM _1api_store_meta WHERE id = 1").Scan(&version); qerr != nil {
		t.Fatalf("read schema_version: %v", qerr)
	}
	if version != 1 {
		t.Fatalf("schema_version after failed vault_v1 = %d, want 1", version)
	}
	var ledger int
	if qerr := db.QueryRow("SELECT count(*) FROM _1api_schema_migrations").Scan(&ledger); qerr != nil {
		t.Fatalf("count ledger: %v", qerr)
	}
	if ledger != 1 {
		t.Fatalf("ledger count after failed vault_v1 = %d, want 1", ledger)
	}
	for _, table := range []string{"vault_kek_meta", "vault_providers", "vault_credentials", "vault_credential_versions", "vault_upstream_revocations"} {
		var n int
		if qerr := db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?", table).Scan(&n); qerr != nil {
			t.Fatalf("catalog query: %v", qerr)
		}
		if n != 0 {
			t.Fatalf("table %s remains after rolled-back vault_v1", table)
		}
	}
	var pre int
	if qerr := db.QueryRow("SELECT count(*) FROM pre_vault WHERE value='preserved'").Scan(&pre); qerr != nil || pre != 1 {
		t.Fatalf("preexisting row lost after rollback: n=%d err=%v", pre, qerr)
	}
	_ = db.Close()

	// A fixed explicit Migrate retries from the preserved v1 state.
	if err := Migrate(ctx, cfg); err != nil {
		t.Fatalf("Migrate retry: %v", err)
	}
	s := vaultSchemaOpen(t, cfg)
	defer func() { _ = s.Close() }()
	if got := vaultSchemaCatalogCount(t, s, "table", "vault_credential_versions"); got != 1 {
		t.Fatalf("vault tables missing after retry")
	}
	if got := queryInt(t, s, "SELECT count(*) FROM pre_vault"); got != 1 {
		t.Fatalf("preexisting row lost after retry")
	}
	if got := s.IntegrityManifestStatus().State; got != IntegrityManifestVerified {
		t.Fatalf("manifest state after retry Migrate = %s, want verified", got)
	}
}

func TestVaultSchemaConstraintsAndForeignKeys(t *testing.T) {
	ctx := context.Background()
	cfg, _ := schemaInitStore(t)
	s := vaultSchemaOpen(t, cfg)
	defer func() { _ = s.Close() }()

	execOK := func(query string, args ...any) {
		t.Helper()
		if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, query, args...)
			return err
		}); err != nil {
			t.Fatalf("expected success for %q: %v", query, err)
		}
	}
	execFail := func(name, query string, args ...any) {
		t.Helper()
		err := s.WriteTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, query, args...)
			return err
		})
		if err == nil {
			t.Fatalf("%s: expected constraint/trigger failure, got nil", name)
		}
	}

	now := "2026-12-17T00:00:00Z"
	digest := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	zero32 := make([]byte, 32)
	nonce12 := make([]byte, 12)
	ct := make([]byte, 17)
	wrapped := make([]byte, 48)
	const versionInsertHead = `INSERT INTO vault_credential_versions(credential_id,version,status,provider_id,provider_name,adapter_id,auth_scheme,
		provider_metadata_digest,secret_algorithm_id,secret_nonce,ciphertext,ciphertext_sha256,
		dek_wrap_algorithm_id,kek_version,dek_wrap_nonce,wrapped_dek,created_at`
	const versionInsertVals = `) VALUES (?,?,?,'p1','Provider One','openai','bearer',?,'AES-256-GCM',?,?,?,'AES-256-GCM',1,?,?,?`

	// Valid provider + credential + active version fixture.
	execOK(`INSERT INTO vault_providers(provider_id,provider_name,adapter_id,base_url,auth_scheme,metadata_json,metadata_digest,created_at,updated_at)
		VALUES ('p1','Provider One','openai','https://example.invalid','bearer','{}',?,?,?)`, digest, now, now)
	execOK(`INSERT INTO vault_providers(provider_id,provider_name,adapter_id,base_url,auth_scheme,metadata_json,metadata_digest,created_at,updated_at)
		VALUES ('p2','Provider Two','openai','https://example.invalid','bearer','{}',?,?,?)`, digest, now, now)
	execOK(`INSERT INTO vault_credentials(credential_id,provider_id,label,status,active_version,created_at,updated_at)
		VALUES ('cred-00000001','p1','First','active',NULL,?,?)`, now, now)
	execOK(versionInsertHead+`,activated_at`+versionInsertVals+`,?)`,
		"cred-00000001", 1, "active", digest, nonce12, ct, zero32, nonce12, wrapped, now, now)
	execOK(`UPDATE vault_credentials SET active_version = 1 WHERE credential_id = 'cred-00000001'`)
	if got := queryInt(t, s, "PRAGMA foreign_keys"); got != 1 {
		t.Fatalf("PRAGMA foreign_keys = %d, want 1", got)
	}

	// CHECK constraints on vault_kek_meta.
	execOK(`INSERT INTO vault_kek_meta(id,kek_version,provider_kind,protection_level,algorithm_id,created_at,updated_at)
		VALUES (1,1,'passphrase','passphrase (Argon2id)','AES-256-GCM',?,?)`, now, now)
	execFail("kek_meta second row", `INSERT INTO vault_kek_meta(id,kek_version,provider_kind,protection_level,algorithm_id,created_at,updated_at)
		VALUES (2,1,'passphrase','passphrase (Argon2id)','AES-256-GCM',?,?)`, now, now)
	execFail("kek_meta invalid kind", `UPDATE vault_kek_meta SET provider_kind='hardware' WHERE id=1`)
	execFail("kek_meta dishonest label", `UPDATE vault_kek_meta SET protection_level='hardware-backed' WHERE id=1`)
	execFail("kek_meta invalid algorithm", `UPDATE vault_kek_meta SET algorithm_id='AES-128-GCM' WHERE id=1`)
	execFail("kek_meta zero version", `UPDATE vault_kek_meta SET kek_version=0 WHERE id=1`)

	// CHECK constraints on credentials and versions; revoked_upstream accepted.
	execFail("credential invalid status", `INSERT INTO vault_credentials(credential_id,provider_id,label,status,active_version,created_at,updated_at)
		VALUES ('cred-bad-status','p1','Bad','bogus',NULL,?,?)`, now, now)
	execFail("credential short id", `INSERT INTO vault_credentials(credential_id,provider_id,label,status,active_version,created_at,updated_at)
		VALUES ('short','p1','Bad','imported',NULL,?,?)`, now, now)
	execFail("credential missing provider", `INSERT INTO vault_credentials(credential_id,provider_id,label,status,active_version,created_at,updated_at)
		VALUES ('cred-noprov','p-missing','Bad','imported',NULL,?,?)`, now, now)
	execFail("credential active_version must reference active version", `UPDATE vault_credentials SET active_version=2 WHERE credential_id='cred-00000001'`)
	execFail("credential active_version nonexistent FK", `UPDATE vault_credentials SET active_version=99 WHERE credential_id='cred-00000001'`)
	execFail("credential insert with non-null active_version before version exists",
		`INSERT INTO vault_credentials(credential_id,provider_id,label,status,active_version,created_at,updated_at)
		VALUES ('cred-early','p1','Early','active',1,?,?)`, now, now)

	// A credential whose version exists but is not active cannot point at it.
	execOK(`INSERT INTO vault_credentials(credential_id,provider_id,label,status,active_version,created_at,updated_at)
		VALUES ('cred-nonactive','p1','NonActive','active',NULL,?,?)`, now, now)
	execOK(versionInsertHead+versionInsertVals+`)`,
		"cred-nonactive", 1, "retired", digest, nonce12, ct, zero32, nonce12, wrapped, now)
	execFail("credential active_version non-active trigger", `UPDATE vault_credentials SET active_version=1 WHERE credential_id='cred-nonactive'`)

	execFail("version invalid status", versionInsertHead+versionInsertVals+`)`,
		"cred-00000001", 3, "bogus", digest, nonce12, ct, zero32, nonce12, wrapped, now)
	execFail("version unknown credential FK", `INSERT INTO vault_credential_versions(credential_id,version,status,provider_id,provider_name,adapter_id,auth_scheme,
		provider_metadata_digest,secret_algorithm_id,secret_nonce,ciphertext,ciphertext_sha256,
		dek_wrap_algorithm_id,kek_version,dek_wrap_nonce,wrapped_dek,created_at)
		VALUES ('cred-missing',1,'retired','p1','Provider One','openai','bearer',?,'AES-256-GCM',?,?,?,'AES-256-GCM',1,?,?,?)`,
		digest, nonce12, ct, zero32, nonce12, wrapped, now)
	execFail("version invalid secret algorithm", `INSERT INTO vault_credential_versions(credential_id,version,status,provider_id,provider_name,adapter_id,auth_scheme,
		provider_metadata_digest,secret_algorithm_id,secret_nonce,ciphertext,ciphertext_sha256,
		dek_wrap_algorithm_id,kek_version,dek_wrap_nonce,wrapped_dek,created_at)
		VALUES ('cred-00000001',4,'retired','p1','Provider One','openai','bearer',?,'AES-128-GCM',?,?,?,'AES-256-GCM',1,?,?,?)`,
		digest, nonce12, ct, zero32, nonce12, wrapped, now)
	execFail("version invalid wrap algorithm", `INSERT INTO vault_credential_versions(credential_id,version,status,provider_id,provider_name,adapter_id,auth_scheme,
		provider_metadata_digest,secret_algorithm_id,secret_nonce,ciphertext,ciphertext_sha256,
		dek_wrap_algorithm_id,kek_version,dek_wrap_nonce,wrapped_dek,created_at)
		VALUES ('cred-00000001',4,'retired','p1','Provider One','openai','bearer',?,'AES-256-GCM',?,?,?,'AES-128-GCM',1,?,?,?)`,
		digest, nonce12, ct, zero32, nonce12, wrapped, now)
	execFail("version bad nonce length", `INSERT INTO vault_credential_versions(credential_id,version,status,provider_id,provider_name,adapter_id,auth_scheme,
		provider_metadata_digest,secret_algorithm_id,secret_nonce,ciphertext,ciphertext_sha256,
		dek_wrap_algorithm_id,kek_version,dek_wrap_nonce,wrapped_dek,created_at)
		VALUES ('cred-00000001',4,'retired','p1','Provider One','openai','bearer',?,'AES-256-GCM',?,?,?,'AES-256-GCM',1,?,?,?)`,
		digest, make([]byte, 11), ct, zero32, nonce12, wrapped, now)
	execFail("version short ciphertext", `INSERT INTO vault_credential_versions(credential_id,version,status,provider_id,provider_name,adapter_id,auth_scheme,
		provider_metadata_digest,secret_algorithm_id,secret_nonce,ciphertext,ciphertext_sha256,
		dek_wrap_algorithm_id,kek_version,dek_wrap_nonce,wrapped_dek,created_at)
		VALUES ('cred-00000001',4,'retired','p1','Provider One','openai','bearer',?,'AES-256-GCM',?,?,?,'AES-256-GCM',1,?,?,?)`,
		digest, nonce12, make([]byte, 16), zero32, nonce12, wrapped, now)
	execFail("version bad wrapped_dek length", `INSERT INTO vault_credential_versions(credential_id,version,status,provider_id,provider_name,adapter_id,auth_scheme,
		provider_metadata_digest,secret_algorithm_id,secret_nonce,ciphertext,ciphertext_sha256,
		dek_wrap_algorithm_id,kek_version,dek_wrap_nonce,wrapped_dek,created_at)
		VALUES ('cred-00000001',4,'retired','p1','Provider One','openai','bearer',?,'AES-256-GCM',?,?,?,'AES-256-GCM',1,?,?,?)`,
		digest, nonce12, ct, zero32, nonce12, make([]byte, 47), now)

	// Version status revoked_upstream is accepted by the CHECK constraint.
	execOK(`INSERT INTO vault_credentials(credential_id,provider_id,label,status,active_version,created_at,updated_at)
		VALUES ('cred-00000002','p1','Second','active',NULL,?,?)`, now, now)
	execOK(versionInsertHead+`,revoked_at`+versionInsertVals+`,?)`,
		"cred-00000002", 1, "revoked_upstream", digest, nonce12, ct, zero32, nonce12, wrapped, now, now)

	// Active-version triggers: activating a new version while the pointer still
	// points at the old version fails; pinned rotation order succeeds.
	execOK(`INSERT INTO vault_credentials(credential_id,provider_id,label,status,active_version,created_at,updated_at)
		VALUES ('cred-rotate-1','p1','Rotate','active',NULL,?,?)`, now, now)
	execOK(versionInsertHead+`,activated_at`+versionInsertVals+`,?)`,
		"cred-rotate-1", 1, "active", digest, nonce12, ct, zero32, nonce12, wrapped, now, now)
	execOK(`UPDATE vault_credentials SET active_version=1 WHERE credential_id='cred-rotate-1'`)
	execOK(versionInsertHead+versionInsertVals+`)`,
		"cred-rotate-1", 2, "pending", digest, nonce12, ct, zero32, nonce12, wrapped, now)
	execFail("active pointer trigger wrong order", `UPDATE vault_credential_versions SET status='active' WHERE credential_id='cred-rotate-1' AND version=2`)
	if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE vault_credentials SET active_version=NULL, updated_at=? WHERE credential_id='cred-rotate-1'`, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE vault_credential_versions SET status='retired', retired_at=? WHERE credential_id='cred-rotate-1' AND version=1`, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE vault_credential_versions SET status='active', activated_at=? WHERE credential_id='cred-rotate-1' AND version=2`, now); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE vault_credentials SET active_version=2, updated_at=? WHERE credential_id='cred-rotate-1'`, now)
		return err
	}); err != nil {
		t.Fatalf("pinned rotation order rejected: %v", err)
	}

	// Partial unique index: cannot have a second active version for one credential.
	execFail("second active version", versionInsertHead+versionInsertVals+`)`,
		"cred-rotate-1", 3, "active", digest, nonce12, ct, zero32, nonce12, wrapped, now)

	// Provider-id must match credential provider-id on version insert.
	execFail("version provider mismatch trigger", `INSERT INTO vault_credential_versions(credential_id,version,status,provider_id,provider_name,adapter_id,auth_scheme,
		provider_metadata_digest,secret_algorithm_id,secret_nonce,ciphertext,ciphertext_sha256,
		dek_wrap_algorithm_id,kek_version,dek_wrap_nonce,wrapped_dek,created_at)
		VALUES ('cred-00000001',5,'retired','p2','Provider Two','openai','bearer',?,'AES-256-GCM',?,?,?,'AES-256-GCM',1,?,?,?)`,
		digest, nonce12, ct, zero32, nonce12, wrapped, now)

	// vault_upstream_revocations: FK, confirmation CHECK and append-only triggers.
	execFail("upstream revocation unknown version FK", `INSERT INTO vault_upstream_revocations(credential_id,version,provider_id,attempt_state,requested_at,requested_by)
		VALUES ('cred-00000001',99,'p1','requested',?,'actor')`, now)
	execFail("upstream revocation confirmed without fields", `INSERT INTO vault_upstream_revocations(credential_id,version,provider_id,attempt_state,requested_at,requested_by)
		VALUES ('cred-00000001',1,'p1','confirmed',?,'actor')`, now)
	execFail("upstream revocation failed with confirmation", `INSERT INTO vault_upstream_revocations(credential_id,version,provider_id,attempt_state,requested_at,requested_by,confirmed_at,confirmation_reference)
		VALUES ('cred-00000001',1,'p1','failed',?,'actor',?,'ref-1')`, now, now)
	execOK(`INSERT INTO vault_upstream_revocations(credential_id,version,provider_id,attempt_state,requested_at,requested_by)
		VALUES ('cred-00000001',1,'p1','requested',?,'actor')`, now)
	execOK(`INSERT INTO vault_upstream_revocations(credential_id,version,provider_id,attempt_state,requested_at,requested_by,confirmed_at,confirmation_reference)
		VALUES ('cred-00000001',1,'p1','confirmed',?,'actor',?,'ref-1')`, now, now)
	execFail("upstream revocation no update", `UPDATE vault_upstream_revocations SET attempt_state='failed' WHERE id=1`)
	execFail("upstream revocation no delete", `DELETE FROM vault_upstream_revocations WHERE id=1`)

	if n := vaultSchemaForeignKeyCheck(t, s); n != 0 {
		t.Fatalf("PRAGMA foreign_key_check = %d rows, want 0", n)
	}
	if got := queryString(t, s, "PRAGMA quick_check"); got != "ok" {
		t.Fatalf("quick_check = %q, want ok", got)
	}
}
