package store

// Explicit schema migration entry points. Open validates and refuses
// older schemas without migrating; Migrate(ctx, cfg) and Store.Migrate(ctx) are
// the only APIs that apply registered migrations, and both fail closed on
// missing/unknown/newer/inconsistent metadata or a failed migration.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Migrate explicitly applies pending registered schema migrations to an
// existing initialized datastore. It never creates or initializes a missing
// datastore, never repairs missing metadata, and never modifies a newer or
// inconsistent store. It uses the same path/WAL/quick_check/process-lock
// preconditions as Open, applies migrations in explicit transactions via the
// versioned framework, verifies the latest schema, closes the database and
// releases the lock. Calling Migrate on a store already at the latest schema is
// an idempotent no-op.
func Migrate(ctx context.Context, cfg Config) error {
	if ctx == nil {
		ctx = context.Background()
	}
	cfg, err := cfg.normalized()
	if err != nil {
		return err
	}
	if looksLikeUNCPath(cfg.Path) {
		return fmt.Errorf("%w: UNC/network path rejected", ErrNetworkFilesystem)
	}
	absPath, err := filepath.Abs(cfg.Path)
	if err != nil {
		return fmt.Errorf("%w: resolve datastore path", ErrInvalidConfig)
	}
	if info, lerr := os.Lstat(absPath); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: refusing symlinked datastore path", ErrInvalidConfig)
	} else if lerr != nil && !errors.Is(lerr, os.ErrNotExist) {
		return fmt.Errorf("%w: stat datastore path", ErrStoreIO)
	}
	resolvedPath, err := resolveDatastorePath(absPath)
	if err != nil {
		return err
	}
	if looksLikeUNCPath(resolvedPath) {
		return fmt.Errorf("%w: resolved UNC/network path rejected", ErrNetworkFilesystem)
	}
	if err := checkFilesystem(resolvedPath); err != nil {
		return err
	}
	parent := filepath.Dir(resolvedPath)
	parentInfo, perr := os.Stat(parent)
	if perr != nil {
		return fmt.Errorf("%w: stat data directory", ErrStoreIO)
	}
	if !parentInfo.IsDir() {
		return fmt.Errorf("%w: data directory path is not a directory", ErrInvalidConfig)
	}
	if err := verifyDataDirPermissions(parent); err != nil {
		return err
	}
	otherState, err := detectOtherState(parent)
	if err != nil {
		return err
	}
	if _, err := validateExistingDatastore(resolvedPath, otherState, false); err != nil {
		return err
	}

	lockPath := resolvedPath + ".lock"
	_, lockStatErr := os.Lstat(lockPath)
	lockExisted := lockStatErr == nil
	lock, err := acquireProcessLock(lockPath)
	if err != nil {
		return err
	}
	releaseLock := true
	defer func() {
		if releaseLock {
			if err := lock.close(); err == nil && !lockExisted {
				_ = os.Remove(lockPath)
			}
		}
	}()

	otherState, err = detectOtherState(parent)
	if err != nil {
		return err
	}
	pageSize, err := validateExistingDatastore(resolvedPath, otherState, true)
	if err != nil {
		return err
	}
	// Verify a present integrity manifest fail-closed before SQLite opens
	// when no valid non-empty WAL exists (absent allowed, WAL boot skipped).
	if _, err := evaluateIntegrityManifestAtOpen(ctx, resolvedPath, pageSize); err != nil {
		return err
	}

	f, err := openExistingFileNoFollow(resolvedPath)
	if err != nil {
		return err
	}
	if err := secureFilePermissions(f); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("%w: close datastore file", ErrStoreIO)
	}

	db, err := sql.Open(sqliteDriverName, buildDSN(resolvedPath, cfg.BusyTimeout))
	if err != nil {
		return fmt.Errorf("%w: open datastore", ErrStoreIO)
	}
	closeDB := true
	defer func() {
		if closeDB {
			_ = db.Close()
		}
	}()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	db.SetConnMaxIdleTime(0)

	s := &Store{
		path:        resolvedPath,
		busyTimeout: cfg.BusyTimeout,
		db:          db,
	}
	if err := s.configureBaseline(ctx); err != nil {
		return err
	}
	if err := s.runIntegrityPragma(ctx, "PRAGMA quick_check", "quick_check"); err != nil {
		return err
	}
	var appID int64
	if err := db.QueryRowContext(ctx, "PRAGMA application_id").Scan(&appID); err != nil {
		return sanitizeIntegrityError(err, "application_id check")
	}
	if uint32(appID) != storeApplicationID {
		return fmt.Errorf("%w: datastore is not an explicitly initialized 1API store", ErrStoreNotInitialized)
	}
	if err := migrateDatabase(ctx, db, defaultStoreMigrations); err != nil {
		return err
	}
	if _, err := validateStoreSchemaLatest(ctx, db, defaultStoreMigrations); err != nil {
		return err
	}
	if err := verifyResolvedPath(absPath, resolvedPath); err != nil {
		return err
	}
	if err := db.Close(); err != nil {
		return fmt.Errorf("%w: close datastore", ErrStoreIO)
	}
	closeDB = false
	if manifestErr := writeManifestAfterClose(ctx, resolvedPath); manifestErr != nil {
		return manifestErr
	}
	if err := lock.close(); err != nil {
		return fmt.Errorf("%w: release process lock", ErrStoreIO)
	}
	releaseLock = false
	return nil
}

// Migrate explicitly applies pending registered schema migrations on an open
// store. Open validates the latest schema and refuses older schemas, so a
// normally opened store is already current and this is an idempotent no-op that
// verifies schema consistency under the store's process lock. Closed or nil
// stores fail closed with ErrStoreClosed.
func (s *Store) Migrate(ctx context.Context) error {
	if s == nil || s.db == nil || s.closed.Load() {
		return ErrStoreClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := migrateDatabase(ctx, s.db, defaultStoreMigrations); err != nil {
		return err
	}
	state, err := validateStoreSchemaLatest(ctx, s.db, defaultStoreMigrations)
	if err != nil {
		return err
	}
	if s.schemaVersion.Load() != state.schemaVersion {
		s.schemaVersion.Store(state.schemaVersion)
	}
	return nil
}
