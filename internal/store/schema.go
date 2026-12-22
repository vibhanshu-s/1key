package store

// Explicit application schema versioning and versioned migration framework.
//
// The store keeps the existing _1api_store_meta row (format_version = 1) and
// adds an explicit schema_version alongside a _1api_schema_migrations ledger.
// Open validates the schema metadata and ledger read-only and fails closed when
// validation fails or when the database is older than the latest schema
// (ErrStoreSchemaMigrationRequired). Open never migrates implicitly.
// Migrate/Migrate(ctx, Config) apply registered migrations explicitly, one
// migration per BEGIN IMMEDIATE transaction, and Init creates the latest schema.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// CurrentSchemaVersion is the latest application schema version supported by
// this build. It equals the highest version in defaultStoreMigrations.
const CurrentSchemaVersion = 3

// Migration describes one ordered, forward-only schema migration. Versions
// must be contiguous starting at 1 with unique non-empty names; Apply runs
// inside a single transaction together with the ledger/version update so a
// failed migration rolls back atomically.
type Migration struct {
	Version int
	Name    string
	Apply   func(ctx context.Context, tx *sql.Tx) error
}

// defaultStoreMigrations is the production migration registry. Phase 2 vault
// schema tasks extend this registry rather than altering Open/Init ad hoc.
// Version 2 is reserved for vault_v1. Any later migration task MUST append a new contiguous version 3
// entry (and bump CurrentSchemaVersion) rather than reusing or editing
// version 2.
var defaultStoreMigrations = []Migration{
	{Version: 1, Name: "base", Apply: migrateBase},
	{Version: 2, Name: "vault_v1", Apply: migrateVaultV1},
	{Version: 3, Name: "onekey_v1", Apply: migrateOnekeyV1},
}

// migrateBase establishes the baseline store schema version. The framework
// bookkeeping tables are created by Init or exist in an initialized store;
// application tables are added by later
// migrations.
func migrateBase(context.Context, *sql.Tx) error {
	return nil
}

type appliedMigration struct {
	Version int64
	Name    string
}

type schemaState struct {
	formatVersion int64
	schemaVersion int64
	applied       []appliedMigration
}

func schemaMissingError(detail string) error {
	// Preserve errors.Is(err, ErrStoreCorrupt) compatibility for databases that
	// carry the 1Key application-id marker but lost their metadata marker.
	return fmt.Errorf("%w: %w: %s", ErrStoreSchemaMissing, ErrStoreCorrupt, detail)
}

func schemaInvalidError(detail string) error {
	return fmt.Errorf("%w: %s", ErrStoreSchemaInvalid, detail)
}

// validateMigrations enforces an ordered, contiguous, duplicate-free registry
// before any migration transaction is attempted.
func validateMigrations(migrations []Migration) error {
	if len(migrations) == 0 {
		return schemaInvalidError("migration registry is empty")
	}
	seenNames := make(map[string]struct{}, len(migrations))
	for i, m := range migrations {
		if m.Version != i+1 {
			return schemaInvalidError("migration registry has a gap, duplicate or out-of-order version")
		}
		name := strings.TrimSpace(m.Name)
		if name == "" {
			return schemaInvalidError("migration registry contains an empty migration name")
		}
		if _, dup := seenNames[name]; dup {
			return schemaInvalidError("migration registry contains a duplicate migration name")
		}
		seenNames[name] = struct{}{}
		if m.Apply == nil {
			return schemaInvalidError("migration registry contains a nil migration function")
		}
	}
	return nil
}

func schemaTableExists(ctx context.Context, db *sql.DB, name string) (bool, error) {
	var count int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?", name).Scan(&count); err != nil {
		return false, schemaInvalidError("schema metadata catalog could not be read")
	}
	return count > 0, nil
}

func schemaMetaColumns(ctx context.Context, db *sql.DB) (map[string]bool, error) {
	rows, err := db.QueryContext(ctx, "PRAGMA table_info(_1api_store_meta)")
	if err != nil {
		return nil, schemaMissingError("datastore metadata table is unreadable")
	}
	defer func() { _ = rows.Close() }()
	cols := make(map[string]bool)
	for rows.Next() {
		var cid, notNull, pk int
		var name, typ string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
			return nil, schemaMissingError("datastore metadata table is unreadable")
		}
		cols[strings.ToLower(name)] = true
	}
	if err := rows.Err(); err != nil {
		return nil, schemaMissingError("datastore metadata table is unreadable")
	}
	return cols, nil
}

// inspectStoreSchemaWith validates explicit schema metadata and the migration
// ledger against the supplied ordered registry. It permits versions from 0 up
// to the registry latest (version 0 = initialized metadata with no migrations
// applied); callers decide whether older versions require explicit migration.
func inspectStoreSchemaWith(ctx context.Context, db *sql.DB, migrations []Migration) (schemaState, error) {
	var state schemaState
	if err := validateMigrations(migrations); err != nil {
		return state, err
	}
	maxVersion := int64(migrations[len(migrations)-1].Version)

	hasMeta, err := schemaTableExists(ctx, db, "_1api_store_meta")
	if err != nil {
		return state, err
	}
	if !hasMeta {
		return state, schemaMissingError("datastore metadata table is missing")
	}
	cols, err := schemaMetaColumns(ctx, db)
	if err != nil {
		return state, err
	}
	if !cols["id"] || !cols["format_version"] {
		return state, schemaMissingError("datastore metadata columns are missing")
	}
	if !cols["schema_version"] {
		return state, schemaMissingError("datastore schema version metadata is missing")
	}

	if err := db.QueryRowContext(ctx, "SELECT format_version, schema_version FROM _1api_store_meta WHERE id = 1").Scan(&state.formatVersion, &state.schemaVersion); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return state, schemaMissingError("datastore metadata marker is missing")
		}
		return state, schemaMissingError("datastore schema metadata is unreadable")
	}
	if state.formatVersion != storeFormatVersion {
		return state, fmt.Errorf("%w: %w: datastore format version is unsupported", ErrStoreSchemaUnsupported, ErrStoreCorrupt)
	}
	if state.schemaVersion < 0 {
		return state, fmt.Errorf("%w: schema version is unknown or unsupported", ErrStoreSchemaUnsupported)
	}
	if state.schemaVersion > maxVersion {
		return state, fmt.Errorf("%w: schema version is newer than this build supports", ErrStoreSchemaNewer)
	}

	hasLedger, err := schemaTableExists(ctx, db, "_1api_schema_migrations")
	if err != nil {
		return state, err
	}
	if !hasLedger {
		return state, schemaMissingError("schema migration ledger table is missing")
	}
	rows, err := db.QueryContext(ctx, "SELECT version, name FROM _1api_schema_migrations ORDER BY version")
	if err != nil {
		return state, schemaInvalidError("schema migration ledger is unreadable")
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var rec appliedMigration
		if err := rows.Scan(&rec.Version, &rec.Name); err != nil {
			return state, schemaInvalidError("schema migration ledger is unreadable")
		}
		state.applied = append(state.applied, rec)
	}
	if err := rows.Err(); err != nil {
		return state, schemaInvalidError("schema migration ledger is unreadable")
	}

	wantCount := int(state.schemaVersion)
	if len(state.applied) != wantCount {
		return state, schemaInvalidError("schema migration ledger is incomplete or has extra entries")
	}
	for i, rec := range state.applied {
		wantVersion := int64(i + 1)
		if rec.Version != wantVersion {
			return state, schemaInvalidError("schema migration ledger has a gap, duplicate or out-of-order version")
		}
		if rec.Name != migrations[i].Name {
			return state, schemaInvalidError("schema migration ledger name does not match the registered migration")
		}
	}
	return state, nil
}

// validateStoreSchemaLatest requires the database to be at the latest schema
// version supported by the supplied registry. Older versions return
// ErrStoreSchemaMigrationRequired; Open never migrates implicitly.
func validateStoreSchemaLatest(ctx context.Context, db *sql.DB, migrations []Migration) (schemaState, error) {
	state, err := inspectStoreSchemaWith(ctx, db, migrations)
	if err != nil {
		return state, err
	}
	latest := int64(migrations[len(migrations)-1].Version)
	if state.schemaVersion < latest {
		return state, fmt.Errorf("%w: schema version %d is older than supported version %d", ErrStoreSchemaMigrationRequired, state.schemaVersion, latest)
	}
	return state, nil
}

// migrateDatabase applies all pending registered migrations to db in order,
// one explicit transaction per migration. The version/ledger update is part of
// the same transaction as Apply, so a failure rolls back the whole migration.
// It validates the registry and current ledger first and fails closed on any
// inconsistency; it never repairs metadata or migrates newer/unknown schemas.
func migrateDatabase(ctx context.Context, db *sql.DB, migrations []Migration) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateMigrations(migrations); err != nil {
		return err
	}
	state, err := inspectStoreSchemaWith(ctx, db, migrations)
	if err != nil {
		return err
	}
	latest := int64(migrations[len(migrations)-1].Version)
	if state.schemaVersion == latest {
		return nil
	}

	for version := state.schemaVersion + 1; version <= latest; version++ {
		m := migrations[version-1]
		if err := applyOneMigration(ctx, db, m, version-1); err != nil {
			return err
		}
	}
	final, err := inspectStoreSchemaWith(ctx, db, migrations)
	if err != nil {
		return err
	}
	if final.schemaVersion != latest {
		return schemaInvalidError("schema version did not reach the registry latest after migration")
	}
	return nil
}

func applyOneMigration(ctx context.Context, db *sql.DB, m Migration, fromVersion int64) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("%w: schema migration %d could not start", ErrStoreMigrationFailed, m.Version)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	var current int64
	if err := tx.QueryRowContext(ctx, "SELECT schema_version FROM _1api_store_meta WHERE id = 1").Scan(&current); err != nil {
		return schemaInvalidError("schema version could not be read during migration")
	}
	if current != fromVersion {
		return schemaInvalidError("schema version changed unexpectedly during migration")
	}
	var duplicates int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM _1api_schema_migrations WHERE version = ?", m.Version).Scan(&duplicates); err != nil {
		return schemaInvalidError("schema migration ledger could not be checked")
	}
	if duplicates != 0 {
		return schemaInvalidError("schema migration ledger already contains this version")
	}
	if err := m.Apply(ctx, tx); err != nil {
		return fmt.Errorf("%w: schema migration %d failed and was rolled back", ErrStoreMigrationFailed, m.Version)
	}
	res, err := tx.ExecContext(ctx,
		"INSERT INTO _1api_schema_migrations(version, name, applied_at) VALUES (?, ?, ?)",
		m.Version, m.Name, time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return schemaInvalidError("schema migration ledger entry could not be recorded")
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return schemaInvalidError("schema migration ledger entry could not be recorded")
	}
	res, err = tx.ExecContext(ctx,
		"UPDATE _1api_store_meta SET schema_version = ? WHERE id = 1 AND schema_version = ?",
		m.Version, fromVersion)
	if err != nil {
		return schemaInvalidError("schema version metadata could not be updated")
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return schemaInvalidError("schema version metadata could not be updated")
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("%w: schema migration %d could not be committed", ErrStoreMigrationFailed, m.Version)
	}
	committed = true
	return nil
}
