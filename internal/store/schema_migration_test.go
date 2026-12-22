package store

// tests-first coverage for explicit store schema metadata validation and
// the versioned migration framework.
//
// These tests intentionally assert the planned fail-closed behavior before the
// implementation exists (the first run is expected to fail / not compile).

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func schemaRawDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open(sqliteDriverName, buildDSN(path, time.Second))
	if err != nil {
		t.Fatalf("open raw schema db: %v", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func schemaExec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(context.Background(), query, args...); err != nil {
		t.Fatalf("exec %q: %v", query, err)
	}
}

func schemaMutate(t *testing.T, path string, fn func(*sql.DB)) {
	t.Helper()
	db := schemaRawDB(t, path)
	fn(db)
	if err := db.Close(); err != nil {
		t.Fatalf("close raw schema db: %v", err)
	}
	// The raw SQLite mutation intentionally bypasses store.Close, so the T051
	// manifest is stale; remove it to isolate the schema-validation layer.
	t051RemoveManifest(t, path)
}

func schemaInitStore(t *testing.T) (Config, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "1api.db")
	cfg := Config{Path: path, BusyTimeout: time.Second}
	if err := Init(context.Background(), cfg); err != nil {
		t.Fatalf("Init: %v", err)
	}
	return cfg, path
}

func schemaVersionRow(t *testing.T, path string) (formatVersion, schemaVersion int64) {
	t.Helper()
	db := schemaRawDB(t, path)
	defer func() { _ = db.Close() }()
	if err := db.QueryRow("SELECT format_version, schema_version FROM _1api_store_meta WHERE id = 1").Scan(&formatVersion, &schemaVersion); err != nil {
		t.Fatalf("read schema metadata: %v", err)
	}
	return formatVersion, schemaVersion
}

func schemaLedgerRows(t *testing.T, path string) (count int, versions []int64, names []string) {
	t.Helper()
	db := schemaRawDB(t, path)
	defer func() { _ = db.Close() }()
	rows, err := db.Query("SELECT version, name FROM _1api_schema_migrations ORDER BY version")
	if err != nil {
		t.Fatalf("read schema ledger: %v", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var v int64
		var n string
		if err := rows.Scan(&v, &n); err != nil {
			t.Fatalf("scan schema ledger: %v", err)
		}
		versions = append(versions, v)
		names = append(names, n)
		count++
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate schema ledger: %v", err)
	}
	return count, versions, names
}

func schemaAssertSafeError(t *testing.T, err error, canary string) {
	t.Helper()
	if err == nil {
		t.Fatal("expected fail-closed error, got nil")
	}
	if canary != "" && strings.Contains(err.Error(), canary) {
		t.Fatalf("error leaked filesystem path: %v", err)
	}
	lower := strings.ToLower(err.Error())
	for _, forbidden := range []string{"sqlite_", "no such table", "no such column", "malformed", "file is not a database"} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("error leaked raw SQLite detail %q: %v", forbidden, err)
		}
	}
}

func TestInitCreatesLatestValidatedSchemaAndOpenVerifiesIt(t *testing.T) {
	ctx := context.Background()
	cfg, path := schemaInitStore(t)

	formatVersion, schemaVersion := schemaVersionRow(t, path)
	if formatVersion != storeFormatVersion {
		t.Fatalf("format_version = %d, want %d", formatVersion, storeFormatVersion)
	}
	if schemaVersion != CurrentSchemaVersion {
		t.Fatalf("schema_version = %d, want latest %d", schemaVersion, CurrentSchemaVersion)
	}
	count, versions, names := schemaLedgerRows(t, path)
	if count != int(CurrentSchemaVersion) || len(versions) != count || len(names) != count {
		t.Fatalf("migration ledger = count %d versions %v names %v, want %d entries", count, versions, names, CurrentSchemaVersion)
	}
	for i := 0; i < count; i++ {
		if versions[i] != int64(i+1) {
			t.Fatalf("ledger versions = %v, want 1..%d without gaps", versions, CurrentSchemaVersion)
		}
	}
	if names[0] != "base" {
		t.Fatalf("ledger migration 1 name = %q, want base", names[0])
	}

	s, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open initialized latest schema: %v", err)
	}
	defer func() { _ = s.Close() }()
	if s.SchemaVersion() != CurrentSchemaVersion {
		t.Fatalf("Store.SchemaVersion() = %d, want %d", s.SchemaVersion(), CurrentSchemaVersion)
	}
	if err := s.IntegrityCheck(ctx); err != nil {
		t.Fatalf("IntegrityCheck: %v", err)
	}
	if got := queryString(t, s, "PRAGMA quick_check"); got != "ok" {
		t.Fatalf("quick_check = %q, want ok", got)
	}
}

func TestOpenRefusesMissingSchemaMetadataFailClosed(t *testing.T) {
	ctx := context.Background()
	canary := "CANARY_T049_MISSING"
	root := t.TempDir()
	dir := filepath.Join(root, canary)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		seed func(t *testing.T, path string)
	}{
		{
			name: "missing store meta table",
			seed: func(t *testing.T, path string) {
				schemaMutate(t, path, func(db *sql.DB) {
					schemaExec(t, db, "DROP TABLE _1api_store_meta")
				})
			},
		},
		{
			name: "missing store meta row",
			seed: func(t *testing.T, path string) {
				schemaMutate(t, path, func(db *sql.DB) {
					schemaExec(t, db, "DELETE FROM _1api_store_meta WHERE id = 1")
				})
			},
		},
		{
			name: "missing schema_version column",
			seed: func(t *testing.T, path string) {
				schemaMutate(t, path, func(db *sql.DB) {
					schemaExec(t, db, "ALTER TABLE _1api_store_meta RENAME TO old_meta")
					schemaExec(t, db, `CREATE TABLE _1api_store_meta (
						id INTEGER PRIMARY KEY CHECK (id = 1),
						format_version INTEGER NOT NULL CHECK (format_version >= 1)
					)`)
					schemaExec(t, db, "INSERT INTO _1api_store_meta(id, format_version) VALUES (1, 1)")
					schemaExec(t, db, "DROP TABLE old_meta")
				})
			},
		},
		{
			name: "missing migration ledger table",
			seed: func(t *testing.T, path string) {
				schemaMutate(t, path, func(db *sql.DB) {
					schemaExec(t, db, "DROP TABLE _1api_schema_migrations")
				})
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sub := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "-"))
			if err := os.MkdirAll(sub, 0o700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(sub, "1api.db")
			cfg := Config{Path: path, BusyTimeout: time.Second}
			if err := Init(ctx, cfg); err != nil {
				t.Fatalf("Init: %v", err)
			}
			tc.seed(t, path)

			s, err := Open(ctx, cfg)
			if err == nil {
				_ = s.Close()
				t.Fatalf("Open succeeded with %s", tc.name)
			}
			if !errors.Is(err, ErrStoreSchemaMissing) {
				t.Fatalf("Open %s error = %v, want ErrStoreSchemaMissing", tc.name, err)
			}
			schemaAssertSafeError(t, err, canary)

			// Migrate must also refuse missing metadata; it never repairs or
			// re-bootstraps missing schema metadata implicitly.
			if err := Migrate(ctx, cfg); !errors.Is(err, ErrStoreSchemaMissing) {
				t.Fatalf("Migrate %s error = %v, want ErrStoreSchemaMissing", tc.name, err)
			}
		})
	}
}

func TestOpenRefusesUnsupportedUnknownAndNewerSchema(t *testing.T) {
	ctx := context.Background()
	canary := "CANARY_T049_VERSION"
	root := t.TempDir()
	dir := filepath.Join(root, canary)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		seed    func(t *testing.T, path string)
		wantErr error
	}{
		{
			name: "unsupported format version",
			seed: func(t *testing.T, path string) {
				schemaMutate(t, path, func(db *sql.DB) {
					schemaExec(t, db, "UPDATE _1api_store_meta SET format_version = 99 WHERE id = 1")
				})
			},
			wantErr: ErrStoreSchemaUnsupported,
		},
		{
			name: "unsupported negative schema version",
			seed: func(t *testing.T, path string) {
				schemaMutate(t, path, func(db *sql.DB) {
					// Recreate the metadata table without the CHECK constraint so
					// the negative version reaches schema validation rather than
					// failing quick_check first.
					schemaExec(t, db, "ALTER TABLE _1api_store_meta RENAME TO old_meta")
					schemaExec(t, db, `CREATE TABLE _1api_store_meta (
						id INTEGER PRIMARY KEY,
						format_version INTEGER NOT NULL,
						schema_version INTEGER NOT NULL
					)`)
					schemaExec(t, db, "INSERT INTO _1api_store_meta(id, format_version, schema_version) VALUES (1, 1, -1)")
					schemaExec(t, db, "DROP TABLE old_meta")
				})
			},
			wantErr: ErrStoreSchemaUnsupported,
		},
		{
			name: "newer schema version",
			seed: func(t *testing.T, path string) {
				schemaMutate(t, path, func(db *sql.DB) {
					schemaExec(t, db, "UPDATE _1api_store_meta SET schema_version = ? WHERE id = 1", CurrentSchemaVersion+1)
					schemaExec(t, db, "INSERT INTO _1api_schema_migrations(version, name, applied_at) VALUES (?, 'future', '2026-12-17T00:00:00Z')", CurrentSchemaVersion+1)
				})
			},
			wantErr: ErrStoreSchemaNewer,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sub := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "-"))
			if err := os.MkdirAll(sub, 0o700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(sub, "1api.db")
			cfg := Config{Path: path, BusyTimeout: time.Second}
			if err := Init(ctx, cfg); err != nil {
				t.Fatalf("Init: %v", err)
			}
			tc.seed(t, path)
			_, beforeSchema := schemaVersionRow(t, path)

			s, err := Open(ctx, cfg)
			if err == nil {
				_ = s.Close()
				t.Fatalf("Open succeeded with %s", tc.name)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Open %s error = %v, want %v", tc.name, err, tc.wantErr)
			}
			schemaAssertSafeError(t, err, canary)

			err = Migrate(ctx, cfg)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Migrate %s error = %v, want %v", tc.name, err, tc.wantErr)
			}
			schemaAssertSafeError(t, err, canary)
			_, afterSchema := schemaVersionRow(t, path)
			if afterSchema != beforeSchema {
				t.Fatalf("refused Migrate modified schema_version from %d to %d", beforeSchema, afterSchema)
			}
		})
	}
}

func TestOpenRefusesInconsistentMigrationLedgerAndMigrateDoesNotRepair(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		seed func(t *testing.T, path string)
	}{
		{
			name: "missing ledger entry",
			seed: func(t *testing.T, path string) {
				schemaMutate(t, path, func(db *sql.DB) {
					schemaExec(t, db, "DELETE FROM _1api_schema_migrations")
				})
			},
		},
		{
			name: "gap in ledger versions",
			seed: func(t *testing.T, path string) {
				schemaMutate(t, path, func(db *sql.DB) {
					// schema_version=2 expects exactly two contiguous ledger
					// entries; versions 1 and 3 leave a real gap at version 2.
					schemaExec(t, db, "DELETE FROM _1api_schema_migrations")
					schemaExec(t, db, "INSERT INTO _1api_schema_migrations(version, name, applied_at) VALUES (1, 'base', '2026-12-17T00:00:00Z'), (3, 'vault_v1', '2026-12-17T00:00:00Z')")
				})
			},
		},
		{
			name: "extra future ledger entry",
			seed: func(t *testing.T, path string) {
				schemaMutate(t, path, func(db *sql.DB) {
					schemaExec(t, db, "INSERT INTO _1api_schema_migrations(version, name, applied_at) VALUES (?, 'future', '2026-12-17T00:00:00Z')", CurrentSchemaVersion+1)
				})
			},
		},
		{
			name: "migration name mismatch",
			seed: func(t *testing.T, path string) {
				schemaMutate(t, path, func(db *sql.DB) {
					schemaExec(t, db, "UPDATE _1api_schema_migrations SET name = 'tampered' WHERE version = 1")
				})
			},
		},
		{
			name: "duplicate ledger entries",
			seed: func(t *testing.T, path string) {
				schemaMutate(t, path, func(db *sql.DB) {
					schemaExec(t, db, "ALTER TABLE _1api_schema_migrations RENAME TO old_migrations")
					schemaExec(t, db, `CREATE TABLE _1api_schema_migrations (
						version INTEGER NOT NULL,
						name TEXT NOT NULL,
						applied_at TEXT NOT NULL
					)`)
					schemaExec(t, db, "INSERT INTO _1api_schema_migrations(version, name, applied_at) VALUES (1, 'base', 'a'), (1, 'base', 'b')")
					schemaExec(t, db, "DROP TABLE old_migrations")
				})
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, path := schemaInitStore(t)
			tc.seed(t, path)
			before := faultDirSnapshot(t, filepath.Dir(path))

			s, err := Open(ctx, cfg)
			if err == nil {
				_ = s.Close()
				t.Fatalf("Open succeeded with %s", tc.name)
			}
			if !errors.Is(err, ErrStoreSchemaInvalid) {
				t.Fatalf("Open %s error = %v, want ErrStoreSchemaInvalid", tc.name, err)
			}
			schemaAssertSafeError(t, err, "")
			if err := Migrate(ctx, cfg); !errors.Is(err, ErrStoreSchemaInvalid) {
				t.Fatalf("Migrate %s error = %v, want ErrStoreSchemaInvalid", tc.name, err)
			}
			// Refused schema validation/migration must not modify the store.
			after := faultDirSnapshot(t, filepath.Dir(path))
			faultAssertNoChanges(t, before, after)
		})
	}
}

func TestOpenRefusesOlderSchemaUntilExplicitMigrate(t *testing.T) {
	ctx := context.Background()
	cfg, path := schemaInitStore(t)

	// Seed user data that must survive migration.
	s, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open seed store: %v", err)
	}
	if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "CREATE TABLE migration_probe(id INTEGER PRIMARY KEY, value TEXT NOT NULL)"); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO migration_probe(id, value) VALUES (1, 'keep-me'), (2, 'keep-me-too')")
		return err
	}); err != nil {
		_ = s.Close()
		t.Fatalf("seed migration_probe: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close seed store: %v", err)
	}

	// Simulate an older schema version 0 (no applied migrations).
	schemaMutate(t, path, func(db *sql.DB) {
		schemaExec(t, db, "UPDATE _1api_store_meta SET schema_version = 0 WHERE id = 1")
		schemaExec(t, db, "DELETE FROM _1api_schema_migrations")
	})

	s2, err := Open(ctx, cfg)
	if err == nil {
		_ = s2.Close()
		t.Fatal("Open succeeded on older unmigrated schema; must refuse until explicit migrate")
	}
	if !errors.Is(err, ErrStoreSchemaMigrationRequired) {
		t.Fatalf("Open older schema error = %v, want ErrStoreSchemaMigrationRequired", err)
	}
	schemaAssertSafeError(t, err, "")

	// A refused Open must leave schema and data untouched.
	_, schemaVersion := schemaVersionRow(t, path)
	if schemaVersion != 0 {
		t.Fatalf("refused Open changed schema_version to %d", schemaVersion)
	}
	db := schemaRawDB(t, path)
	if got := queryInt(t, &Store{db: db}, "SELECT count(*) FROM migration_probe"); got != 2 {
		t.Fatalf("refused Open lost migration_probe rows: count=%d want 2", got)
	}
	_ = db.Close()

	// Explicit migration upgrades to latest without data loss.
	if err := Migrate(ctx, cfg); err != nil {
		t.Fatalf("explicit Migrate: %v", err)
	}
	_, schemaVersion = schemaVersionRow(t, path)
	if schemaVersion != CurrentSchemaVersion {
		t.Fatalf("schema_version after Migrate = %d, want %d", schemaVersion, CurrentSchemaVersion)
	}
	count, versions, names := schemaLedgerRows(t, path)
	if count != int(CurrentSchemaVersion) || names[0] != "base" || versions[0] != 1 {
		t.Fatalf("ledger after Migrate = count=%d versions=%v names=%v", count, versions, names)
	}

	// Migration is idempotent: a second explicit migration changes nothing.
	db = schemaRawDB(t, path)
	var appliedAtBefore string
	if err := db.QueryRow("SELECT applied_at FROM _1api_schema_migrations WHERE version = 1").Scan(&appliedAtBefore); err != nil {
		t.Fatalf("read applied_at: %v", err)
	}
	_ = db.Close()
	if err := Migrate(ctx, cfg); err != nil {
		t.Fatalf("idempotent Migrate: %v", err)
	}
	db = schemaRawDB(t, path)
	var appliedAtAfter string
	if err := db.QueryRow("SELECT applied_at FROM _1api_schema_migrations WHERE version = 1").Scan(&appliedAtAfter); err != nil {
		t.Fatalf("read applied_at after idempotent migrate: %v", err)
	}
	_ = db.Close()
	if appliedAtAfter != appliedAtBefore {
		t.Fatalf("idempotent Migrate rewrote applied_at: before=%q after=%q", appliedAtBefore, appliedAtAfter)
	}
	count2, _, _ := schemaLedgerRows(t, path)
	if count2 != count {
		t.Fatalf("idempotent Migrate changed ledger count from %d to %d", count, count2)
	}

	// Store opens after explicit migration and all user data is preserved.
	s3, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open after Migrate: %v", err)
	}
	defer func() { _ = s3.Close() }()
	if err := s3.Migrate(ctx); err != nil {
		t.Fatalf("Store.Migrate on latest store (idempotent): %v", err)
	}
	if got := queryInt(t, s3, "SELECT count(*) FROM migration_probe"); got != 2 {
		t.Fatalf("migration_probe count after Migrate = %d, want 2", got)
	}
	if got := queryString(t, s3, "SELECT value FROM migration_probe WHERE id = 2"); got != "keep-me-too" {
		t.Fatalf("migration_probe value = %q, want keep-me-too", got)
	}
	if err := s3.IntegrityCheck(ctx); err != nil {
		t.Fatalf("IntegrityCheck after Migrate: %v", err)
	}
}

func TestMigrateRollsBackInjectedFailureAndRetriesIdempotently(t *testing.T) {
	ctx := context.Background()
	cfg, path := schemaInitStore(t)

	// Seed a row outside the schema migrations and reset to older version 0.
	db := schemaRawDB(t, path)
	schemaExec(t, db, "CREATE TABLE preexisting(id INTEGER PRIMARY KEY, value TEXT NOT NULL)")
	schemaExec(t, db, "INSERT INTO preexisting(id, value) VALUES (1, 'preserved')")
	schemaExec(t, db, "UPDATE _1api_store_meta SET schema_version = 0 WHERE id = 1")
	schemaExec(t, db, "DELETE FROM _1api_schema_migrations")

	mig1 := Migration{
		Version: 1,
		Name:    "create_m1",
		Apply: func(ctx context.Context, tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, "CREATE TABLE m1_table(id INTEGER PRIMARY KEY, value TEXT NOT NULL)"); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, "INSERT INTO m1_table(id, value) VALUES (1, 'm1')")
			return err
		},
	}
	mig2Failing := Migration{
		Version: 2,
		Name:    "create_m2_failing",
		Apply: func(ctx context.Context, tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, "CREATE TABLE m2_table(id INTEGER PRIMARY KEY)"); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO m2_table(id) VALUES (1)"); err != nil {
				return err
			}
			return errors.New("injected migration failure")
		},
	}

	err := migrateDatabase(ctx, db, []Migration{mig1, mig2Failing})
	if !errors.Is(err, ErrStoreMigrationFailed) {
		t.Fatalf("migrateDatabase injected failure = %v, want ErrStoreMigrationFailed", err)
	}
	schemaAssertSafeError(t, err, "")
	if strings.Contains(err.Error(), "injected migration failure") {
		t.Fatalf("migration error leaked underlying detail: %v", err)
	}

	// Migration 1 committed atomically; migration 2 rolled back entirely; the
	// schema version/ledger reflect only complete migration 1 and data survives.
	var version int64
	if err := db.QueryRow("SELECT schema_version FROM _1api_store_meta WHERE id = 1").Scan(&version); err != nil {
		t.Fatalf("read schema_version after failed migration: %v", err)
	}
	if version != 1 {
		t.Fatalf("schema_version after failed migration 2 = %d, want 1", version)
	}
	var ledgerCount int
	if err := db.QueryRow("SELECT count(*) FROM _1api_schema_migrations").Scan(&ledgerCount); err != nil {
		t.Fatalf("count ledger after failed migration: %v", err)
	}
	if ledgerCount != 1 {
		t.Fatalf("ledger count after failed migration 2 = %d, want 1", ledgerCount)
	}
	if got := queryInt(t, &Store{db: db}, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='m1_table'"); got != 1 {
		t.Fatalf("m1_table missing after migration 1 commit: count=%d", got)
	}
	if got := queryInt(t, &Store{db: db}, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='m2_table'"); got != 0 {
		t.Fatalf("m2_table exists after failed migration 2; rollback did not remove partial schema")
	}
	if got := queryInt(t, &Store{db: db}, "SELECT count(*) FROM preexisting"); got != 1 {
		t.Fatalf("preexisting row lost after failed migration: count=%d", got)
	}

	// Open uses the production registry (latest base version 1), so this test
	// store's custom v1 ledger name ("create_m1") does not match the production
	// "base" entry. Open must fail closed (ErrStoreSchemaInvalid) rather than
	// accept the custom-registry state; this is a ledger-name mismatch, not an
	// older-version refusal (the custom v2 migration only exists in the test
	// registry below).
	_ = db.Close()
	// Raw migration edits bypassed store.Close; remove the stale manifest
	// so Open reaches the schema-layer validation under test.
	t051RemoveManifest(t, path)
	if s, err := Open(ctx, cfg); err == nil {
		_ = s.Close()
		t.Fatal("Open accepted custom-registry migration state that does not match the production registry")
	} else if !errors.Is(err, ErrStoreSchemaInvalid) {
		t.Fatalf("Open custom-registry state error = %v, want ErrStoreSchemaInvalid", err)
	}

	// Fix migration 2 and retry: succeeds, preserves data, and is idempotent.
	mig2 := Migration{
		Version: 2,
		Name:    "create_m2_failing",
		Apply: func(ctx context.Context, tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, "CREATE TABLE m2_table(id INTEGER PRIMARY KEY)"); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, "INSERT INTO m2_table(id) VALUES (1)")
			return err
		},
	}
	db = schemaRawDB(t, path)
	if err := migrateDatabase(ctx, db, []Migration{mig1, mig2}); err != nil {
		t.Fatalf("retry migrateDatabase: %v", err)
	}
	if err := db.QueryRow("SELECT schema_version FROM _1api_store_meta WHERE id = 1").Scan(&version); err != nil {
		t.Fatalf("read schema_version after retry: %v", err)
	}
	if version != 2 {
		t.Fatalf("schema_version after retry = %d, want 2", version)
	}
	if got := queryInt(t, &Store{db: db}, "SELECT count(*) FROM _1api_schema_migrations"); got != 2 {
		t.Fatalf("ledger count after retry = %d, want 2", got)
	}
	if got := queryInt(t, &Store{db: db}, "SELECT count(*) FROM m2_table"); got != 1 {
		t.Fatalf("m2_table row count after retry = %d, want 1", got)
	}
	if got := queryString(t, &Store{db: db}, "SELECT value FROM preexisting WHERE id = 1"); got != "preserved" {
		t.Fatalf("preexisting value after retry = %q, want preserved", got)
	}
	// Idempotent third run must be a no-op.
	var appliedAtBefore string
	if err := db.QueryRow("SELECT applied_at FROM _1api_schema_migrations WHERE version = 2").Scan(&appliedAtBefore); err != nil {
		t.Fatalf("read applied_at: %v", err)
	}
	if err := migrateDatabase(ctx, db, []Migration{mig1, mig2}); err != nil {
		t.Fatalf("idempotent migrateDatabase: %v", err)
	}
	var appliedAtAfter string
	if err := db.QueryRow("SELECT applied_at FROM _1api_schema_migrations WHERE version = 2").Scan(&appliedAtAfter); err != nil {
		t.Fatalf("read applied_at after idempotent run: %v", err)
	}
	if appliedAtBefore != appliedAtAfter {
		t.Fatalf("idempotent migrateDatabase rewrote applied_at: before=%q after=%q", appliedAtBefore, appliedAtAfter)
	}
	_ = db.Close()
}

func TestMigrateRejectsDuplicateGapAndInvalidMigrationRegistry(t *testing.T) {
	ctx := context.Background()
	noop := func(context.Context, *sql.Tx) error { return nil }
	registries := []struct {
		name string
		defs []Migration
	}{
		{"duplicate version", []Migration{{1, "a", noop}, {1, "b", noop}}},
		{"gap in versions", []Migration{{1, "a", noop}, {3, "c", noop}}},
		{"not starting at 1", []Migration{{2, "b", noop}}},
		{"duplicate name", []Migration{{1, "a", noop}, {2, "a", noop}}},
		{"empty name", []Migration{{1, " ", noop}}},
		{"nil apply", []Migration{{1, "a", nil}}},
		{"empty registry", nil},
	}
	for _, tc := range registries {
		t.Run(tc.name, func(t *testing.T) {
			_, path := schemaInitStore(t)
			db := schemaRawDB(t, path)
			defer func() { _ = db.Close() }()
			schemaExec(t, db, "UPDATE _1api_store_meta SET schema_version = 0 WHERE id = 1")
			schemaExec(t, db, "DELETE FROM _1api_schema_migrations")
			before := faultDirSnapshot(t, filepath.Dir(path))
			err := migrateDatabase(ctx, db, tc.defs)
			if !errors.Is(err, ErrStoreSchemaInvalid) {
				t.Fatalf("migrateDatabase(%s) = %v, want ErrStoreSchemaInvalid", tc.name, err)
			}
			schemaAssertSafeError(t, err, "")
			var version int64
			if qerr := db.QueryRow("SELECT schema_version FROM _1api_store_meta WHERE id = 1").Scan(&version); qerr != nil {
				t.Fatalf("read schema_version: %v", qerr)
			}
			if version != 0 {
				t.Fatalf("invalid registry changed schema_version to %d", version)
			}
			if got := queryInt(t, &Store{db: db}, "SELECT count(*) FROM _1api_schema_migrations"); got != 0 {
				t.Fatalf("invalid registry changed ledger count to %d", got)
			}
			_ = before
		})
	}
}

func TestMigrateMissingStoreFailsClosedWithoutCreatingFiles(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "1api.db")
	before := faultDirSnapshot(t, dir)
	if err := Migrate(ctx, Config{Path: path, BusyTimeout: time.Second}); !errors.Is(err, ErrStoreNotInitialized) {
		t.Fatalf("Migrate missing store = %v, want ErrStoreNotInitialized", err)
	}
	faultAssertNoChanges(t, before, faultDirSnapshot(t, dir))
}

func TestStoreMigrateClosedOrNilFailsClosed(t *testing.T) {
	ctx := context.Background()
	var nilStore *Store
	if err := nilStore.Migrate(ctx); !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("nil Store.Migrate = %v, want ErrStoreClosed", err)
	}
	cfg, _ := schemaInitStore(t)
	s, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := s.Migrate(ctx); !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("closed Store.Migrate = %v, want ErrStoreClosed", err)
	}
}

func TestCurrentSchemaVersionMatchesDefaultRegistry(t *testing.T) {
	if len(defaultStoreMigrations) == 0 {
		t.Fatal("defaultStoreMigrations is empty")
	}
	if got := defaultStoreMigrations[len(defaultStoreMigrations)-1].Version; got != CurrentSchemaVersion {
		t.Fatalf("registry latest version = %d, CurrentSchemaVersion = %d", got, CurrentSchemaVersion)
	}
	if err := validateMigrations(defaultStoreMigrations); err != nil {
		t.Fatalf("default migration registry invalid: %v", err)
	}
}

func TestConcurrentStoreMigrateAndSchemaVersion(t *testing.T) {
	ctx := context.Background()
	cfg, _ := schemaInitStore(t)
	s, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	const workers = 8
	const iterations = 25
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				if id%2 == 0 {
					if err := s.Migrate(ctx); err != nil {
						errs <- fmt.Errorf("Store.Migrate: %w", err)
						return
					}
					continue
				}
				if got := s.SchemaVersion(); got != CurrentSchemaVersion {
					errs <- fmt.Errorf("SchemaVersion() = %d, want %d", got, CurrentSchemaVersion)
					return
				}
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func TestPackageMigrateRefusesOpenStoreLock(t *testing.T) {
	ctx := context.Background()
	cfg, _ := schemaInitStore(t)
	s, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = s.Close() }()
	if err := Migrate(ctx, cfg); !errors.Is(err, ErrStoreLocked) {
		t.Fatalf("package Migrate while store open = %v, want ErrStoreLocked", err)
	}
}

func TestConcurrentPackageMigrateAndOpenSafe(t *testing.T) {
	ctx := context.Background()
	for iter := 0; iter < 3; iter++ {
		cfg, _ := schemaInitStore(t)
		start := make(chan struct{})
		var wg sync.WaitGroup
		errs := make(chan error, 2)
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			errs <- Migrate(ctx, cfg)
		}()
		go func() {
			defer wg.Done()
			<-start
			s, err := Open(ctx, cfg)
			if err == nil {
				if got := s.SchemaVersion(); got != CurrentSchemaVersion {
					err = fmt.Errorf("SchemaVersion() = %d, want %d", got, CurrentSchemaVersion)
				}
				if closeErr := s.Close(); err == nil {
					err = closeErr
				}
			}
			errs <- err
		}()
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil && !errors.Is(err, ErrStoreLocked) {
				t.Fatalf("iteration %d concurrent Migrate/Open error = %v (want nil or ErrStoreLocked)", iter, err)
			}
		}
		s, err := Open(ctx, cfg)
		if err != nil {
			t.Fatalf("iteration %d final Open: %v", iter, err)
		}
		if got := s.SchemaVersion(); got != CurrentSchemaVersion {
			_ = s.Close()
			t.Fatalf("iteration %d final SchemaVersion() = %d, want %d", iter, got, CurrentSchemaVersion)
		}
		if err := s.Close(); err != nil {
			t.Fatalf("iteration %d final Close: %v", iter, err)
		}
	}
}

func TestConcurrentPackageMigrateAndMigrateSafe(t *testing.T) {
	ctx := context.Background()
	cfg, _ := schemaInitStore(t)
	const workers = 4
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs <- Migrate(ctx, cfg)
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil && !errors.Is(err, ErrStoreLocked) {
			t.Fatalf("concurrent Migrate/Migrate error = %v (want nil or ErrStoreLocked)", err)
		}
	}
	s, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open after concurrent Migrate/Migrate: %v", err)
	}
	defer func() { _ = s.Close() }()
	if got := s.SchemaVersion(); got != CurrentSchemaVersion {
		t.Fatalf("SchemaVersion() after concurrent migrations = %d, want %d", got, CurrentSchemaVersion)
	}
}
