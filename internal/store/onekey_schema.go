package store

// The 1Key tables, schema version 3. CREATE ... IF NOT EXISTS never changes a
// table that is already there: whoever changes one of these must also make
// UpgradeOnekeyTables recognise the form it had before.

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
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

// The tables as they were in the first hours of 2026-12-18. They were then
// changed without a new schema version, so there are 1Keys that still have
// them: names in other letter case counted as different, and only three ways
// to send a key were allowed, which refuses every website login.
const (
	oldKeyName      = "name TEXT PRIMARY KEY CHECK"
	oldAuthStyle    = "auth_style TEXT NOT NULL CHECK (auth_style IN ('bearer','x-api-key','x-goog-api-key'))"
	oldPlaceholders = "key_name TEXT NOT NULL REFERENCES"
)

// UpgradeOnekeyTables gives the 1Key tables their present form if they still
// have an earlier one, and reports whether it did. Rows stay as they are. On
// an error the caller must roll tx back.
func UpgradeOnekeyTables(ctx context.Context, tx *sql.Tx) (bool, error) {
	old := false
	for table, forms := range map[string][]string{"onekey_keys": {oldKeyName, oldAuthStyle}, "onekey_placeholders": {oldPlaceholders}} {
		var q string
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(sql,'') FROM sqlite_schema WHERE type = 'table' AND name = ?`, table).Scan(&q); err != nil {
			return false, err
		}
		q = strings.Join(strings.Fields(q), " ")
		for _, f := range forms {
			old = old || strings.Contains(q, f)
		}
	}
	if !old {
		return false, nil
	}
	const (
		keys         = "name, credential_id, provider, upstream_host, auth_style, status, created_at, updated_at"
		placeholders = "id, token_sha256, token_hint, key_name, project, created_at, expires_at, revoked_at"
	)
	do := append([]string{
		`CREATE TABLE onekey_keys_old AS SELECT ` + keys + ` FROM onekey_keys`,
		`CREATE TABLE onekey_placeholders_old AS SELECT ` + placeholders + ` FROM onekey_placeholders`,
		`DROP TABLE onekey_placeholders`, // first: it refers to the other one
		`DROP TABLE onekey_keys`,
	}, onekeyV1Statements...)
	do = append(do,
		`INSERT INTO onekey_keys (`+keys+`) SELECT `+keys+` FROM onekey_keys_old`,
		`INSERT INTO onekey_placeholders (`+placeholders+`) SELECT `+placeholders+` FROM onekey_placeholders_old`,
		`DROP TABLE onekey_keys_old`,
		`DROP TABLE onekey_placeholders_old`)
	for i, q := range do {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return false, fmt.Errorf("upgrade of the 1Key tables, step %d: %w", i+1, err)
		}
	}
	return true, nil
}
