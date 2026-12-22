package store

// The 1Key tables, schema version 3. The text of these statements is compared
// exactly when a store is opened, so never reformat it.

import (
	"context"
	"database/sql"
)

var onekeyV1Statements = []string{
	`CREATE TABLE IF NOT EXISTS onekey_keys (
		name TEXT PRIMARY KEY COLLATE NOCASE CHECK (length(name) BETWEEN 1 AND 40),
		credential_id TEXT NOT NULL UNIQUE,
		provider TEXT NOT NULL CHECK (provider IN ('openai','anthropic','gemini','openrouter','custom')),
		upstream_host TEXT NOT NULL CHECK (length(upstream_host) BETWEEN 1 AND 253),
		-- bearer | basic | x-api-key | x-goog-api-key | header:<Name> | query:<name>,
		-- validated by gateway.ParseAuthStyle before insert.
		auth_style TEXT NOT NULL CHECK (length(auth_style) BETWEEN 5 AND 80),
		status TEXT NOT NULL CHECK (status IN ('active','revoked')),
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS onekey_placeholders (
		id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
		token_sha256 TEXT NOT NULL UNIQUE CHECK (length(token_sha256) = 64),
		token_hint TEXT NOT NULL CHECK (length(token_hint) <= 16),
		key_name TEXT NOT NULL COLLATE NOCASE REFERENCES onekey_keys(name) ON DELETE CASCADE,
		project TEXT NOT NULL CHECK (length(project) BETWEEN 1 AND 4096),
		created_at TEXT NOT NULL,
		expires_at TEXT,
		revoked_at TEXT
	)`,
	`CREATE INDEX IF NOT EXISTS onekey_placeholders_key ON onekey_placeholders(key_name)`,
}

func migrateOnekeyV1(ctx context.Context, tx *sql.Tx) error {
	for _, stmt := range onekeyV1Statements {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}
