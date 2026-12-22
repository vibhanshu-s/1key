package store

// Phase 2 vault schema migration. The vault schema is store migration version 2, name "vault_v1",
// applied through the migration framework in one transaction together
// with its ledger row and schema_version update. No existing migration is
// modified.
//
// The schema stores ciphertext, nonces, wrapped DEKs and non-secret metadata
// only. There is no plaintext secret, DEK, KEK, passphrase or recovery
// material column. Triggers and foreign keys are defence in depth; AEAD and
// the audit chain/anchor remain the integrity layers.

import (
	"context"
	"database/sql"
)

// vaultV1Statements is the ordered DDL for migration "vault_v1". Statements
// use IF NOT EXISTS so a retried migration application is idempotent at the
// DDL level in addition to the migration framework's ledger transaction.
var vaultV1Statements = []string{
	`CREATE TABLE IF NOT EXISTS vault_kek_meta (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		kek_version INTEGER NOT NULL CHECK (kek_version >= 1),
		provider_kind TEXT NOT NULL CHECK (provider_kind IN ('os-store','passphrase')),
		protection_level TEXT NOT NULL CHECK (protection_level IN
			('OS credential store (software-managed)','passphrase (Argon2id)')),
		algorithm_id TEXT NOT NULL CHECK (algorithm_id = 'AES-256-GCM'),
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS vault_providers (
		provider_id TEXT PRIMARY KEY CHECK (length(provider_id) BETWEEN 1 AND 128),
		provider_name TEXT NOT NULL CHECK (length(provider_name) BETWEEN 1 AND 128),
		adapter_id TEXT NOT NULL CHECK (length(adapter_id) BETWEEN 1 AND 128),
		base_url TEXT NOT NULL CHECK (length(base_url) BETWEEN 1 AND 2048),
		auth_scheme TEXT NOT NULL CHECK (length(auth_scheme) BETWEEN 1 AND 64),
		metadata_json TEXT NOT NULL CHECK (length(metadata_json) <= 16384),
		metadata_digest TEXT NOT NULL CHECK (length(metadata_digest) = 64),
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS vault_credentials (
		credential_id TEXT PRIMARY KEY CHECK (length(credential_id) BETWEEN 8 AND 128),
		provider_id TEXT NOT NULL REFERENCES vault_providers(provider_id),
		label TEXT NOT NULL CHECK (length(label) BETWEEN 1 AND 256),
		status TEXT NOT NULL CHECK (status IN
			('imported','active','suspended','revoked_local','revoked_upstream','purged')),
		active_version INTEGER CHECK (active_version IS NULL OR active_version >= 1),
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL,
		FOREIGN KEY (credential_id, active_version)
			REFERENCES vault_credential_versions(credential_id, version)
	)`,
	`CREATE TABLE IF NOT EXISTS vault_credential_versions (
		credential_id TEXT NOT NULL REFERENCES vault_credentials(credential_id),
		version INTEGER NOT NULL CHECK (version >= 1),
		status TEXT NOT NULL CHECK (status IN
			('pending','active','retired','revoked_local','revoked_upstream','purged')),
		provider_id TEXT NOT NULL REFERENCES vault_providers(provider_id),
		provider_name TEXT NOT NULL,
		adapter_id TEXT NOT NULL,
		auth_scheme TEXT NOT NULL,
		provider_metadata_digest TEXT NOT NULL CHECK (length(provider_metadata_digest) = 64),
		secret_algorithm_id TEXT NOT NULL CHECK (secret_algorithm_id = 'AES-256-GCM'),
		secret_nonce BLOB NOT NULL CHECK (length(secret_nonce) = 12),
		ciphertext BLOB NOT NULL CHECK (length(ciphertext) >= 17),
		ciphertext_sha256 BLOB NOT NULL CHECK (length(ciphertext_sha256) = 32),
		dek_wrap_algorithm_id TEXT NOT NULL CHECK (dek_wrap_algorithm_id = 'AES-256-GCM'),
		kek_version INTEGER NOT NULL CHECK (kek_version >= 1),
		dek_wrap_nonce BLOB NOT NULL CHECK (length(dek_wrap_nonce) = 12),
		wrapped_dek BLOB NOT NULL CHECK (length(wrapped_dek) = 48),
		created_at TEXT NOT NULL,
		activated_at TEXT,
		retired_at TEXT,
		revoked_at TEXT,
		purged_at TEXT,
		PRIMARY KEY (credential_id, version)
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS vault_credential_versions_one_active
		ON vault_credential_versions(credential_id) WHERE status = 'active'`,
	`CREATE TRIGGER IF NOT EXISTS vault_credentials_active_version_insert
		BEFORE INSERT ON vault_credentials WHEN NEW.active_version IS NOT NULL
		BEGIN
			SELECT RAISE(ABORT, 'active_version must reference an active version') WHERE NOT EXISTS (
				SELECT 1 FROM vault_credential_versions v
				WHERE v.credential_id = NEW.credential_id AND v.version = NEW.active_version AND v.status = 'active');
		END`,
	`CREATE TRIGGER IF NOT EXISTS vault_credentials_active_version_update
		BEFORE UPDATE OF active_version ON vault_credentials WHEN NEW.active_version IS NOT NULL
		BEGIN
			SELECT RAISE(ABORT, 'active_version must reference an active version') WHERE NOT EXISTS (
				SELECT 1 FROM vault_credential_versions v
				WHERE v.credential_id = NEW.credential_id AND v.version = NEW.active_version AND v.status = 'active');
		END`,
	`CREATE TRIGGER IF NOT EXISTS vault_credential_versions_active_pointer
		BEFORE UPDATE OF status ON vault_credential_versions WHEN NEW.status = 'active'
		BEGIN
			SELECT RAISE(ABORT, 'active version must match credential active_version') WHERE EXISTS (
				SELECT 1 FROM vault_credentials c
				WHERE c.credential_id = NEW.credential_id AND c.active_version IS NOT NULL AND c.active_version <> NEW.version);
		END`,
	`CREATE TRIGGER IF NOT EXISTS vault_credential_versions_provider_matches
		BEFORE INSERT ON vault_credential_versions
		BEGIN
			SELECT RAISE(ABORT, 'version provider_id must match credential provider_id') WHERE EXISTS (
				SELECT 1 FROM vault_credentials c
				WHERE c.credential_id = NEW.credential_id AND c.provider_id <> NEW.provider_id);
		END`,
	`CREATE TABLE IF NOT EXISTS vault_upstream_revocations (
		id INTEGER PRIMARY KEY AUTOINCREMENT CHECK (id >= 1),
		credential_id TEXT NOT NULL,
		version INTEGER NOT NULL CHECK (version >= 1),
		provider_id TEXT NOT NULL REFERENCES vault_providers(provider_id),
		attempt_state TEXT NOT NULL CHECK (attempt_state IN ('requested','confirmed','failed','unsupported')),
		requested_at TEXT NOT NULL,
		requested_by TEXT NOT NULL,
		confirmed_at TEXT,
		confirmation_reference TEXT,
		CHECK ((attempt_state = 'confirmed') = (confirmed_at IS NOT NULL AND confirmation_reference IS NOT NULL)),
		FOREIGN KEY (credential_id, version)
			REFERENCES vault_credential_versions(credential_id, version)
	)`,
	`CREATE TRIGGER IF NOT EXISTS vault_upstream_revocations_no_update
		BEFORE UPDATE ON vault_upstream_revocations
		BEGIN
			SELECT RAISE(ABORT, 'vault_upstream_revocations is append-only');
		END`,
	`CREATE TRIGGER IF NOT EXISTS vault_upstream_revocations_no_delete
		BEFORE DELETE ON vault_upstream_revocations
		BEGIN
			SELECT RAISE(ABORT, 'vault_upstream_revocations is append-only');
		END`,
}

func migrateVaultV1(ctx context.Context, tx *sql.Tx) error {
	if ctx == nil {
		ctx = context.Background()
	}
	for _, stmt := range vaultV1Statements {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

// SchemaStatements returns the DDL of the vault and 1Key tables and triggers.
func SchemaStatements() []string {
	return append(append([]string(nil), vaultV1Statements...), onekeyV1Statements...)
}
