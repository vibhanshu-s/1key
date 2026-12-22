package store

// Explicit store initialization. A new 1Key datastore is created only
// by Init; Open never creates a database file. Init validates paths and the
// data-directory layout, refuses if a datastore or any other 1Key state
// already exists, initializes a temporary SQLite database in the same
// directory with WAL + synchronous=FULL baseline configuration, the 1Key
// application-id marker and quick_check verification, checkpoints/closes it,
// and publishes it atomically with a no-overwrite hard link. No network
// listeners or external calls are started by Init.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Init explicitly creates and initializes a new embedded store at cfg.Path.
// It fails closed with ErrStoreAlreadyInitialized if the datastore file,
// sidecar state, or other 1Key state (audit anchors/history/roster or key
// material in the data-dir layout) already exists. It never overwrites or
// re-initializes existing state and leaves no partial database or temporary
// files behind on failure.
func Init(ctx context.Context, cfg Config) error {
	return initStore(ctx, cfg, nil)
}

// initStore implements Init with an optional test seam invoked after the
// temporary database has been initialized and before it is validated/published.
// Production callers pass nil; tests use it to deterministically overlap two
// Init calls for different datastore paths in the same directory.
func initStore(ctx context.Context, cfg Config, afterTempInit func(tmpPath string)) error {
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

	createdDirs, err := ensureDataDirForInit(absPath, resolvedPath)
	if err != nil {
		return err
	}
	cleanupDirs := true
	defer func() {
		if cleanupDirs {
			removeCreatedDirs(createdDirs)
		}
	}()

	if err := checkInitTarget(resolvedPath); err != nil {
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
			// Release first, then best-effort remove a newly created lock file.
			// Removal after release avoids deleting the path while the handle
			// still holds the lock; Unix runtime is untested here (Windows
			// covered by tests).
			if err := lock.close(); err == nil && !lockExisted {
				_ = os.Remove(lockPath)
			}
		}
	}()

	// Re-check under the exclusive process lock to close the race with another
	// 1Key process initializing the same data directory.
	if err := checkInitTarget(resolvedPath); err != nil {
		return err
	}

	parent := filepath.Dir(resolvedPath)
	// Best-effort cleanup of temp files left by a prior hard-killed init for
	// this datastore target (under the process lock). Temp names are scoped by
	// a target-path token so cleanup never deletes a concurrent Init's active
	// temporary database for a different filename in the same directory.
	// Legacy untokenized `.1api-init-*.tmp*` leftovers are still cleaned best
	// effort. integrity-manifest temp files are also cleaned best effort.
	// Hard-kill leftover behavior is documented in docs/STORE.md; failure to
	// clean is not fatal to a new explicit init.
	cleanupStaleInitTempFiles(parent, resolvedPath)
	cleanupStaleIntegrityTempFiles(parent)
	tmpFile, err := os.CreateTemp(parent, initTempPattern(resolvedPath))
	if err != nil {
		return fmt.Errorf("%w: create temporary initialization file", ErrStoreIO)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
			_ = os.Remove(tmpPath + "-wal")
			_ = os.Remove(tmpPath + "-shm")
		}
	}()
	if err := secureFilePermissions(tmpFile); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("%w: close temporary initialization file", ErrStoreIO)
	}

	if err := initializeNewDatabase(ctx, tmpPath, cfg.BusyTimeout); err != nil {
		return err
	}
	if afterTempInit != nil {
		afterTempInit(tmpPath)
	}
	if _, err := validateExistingDatastore(tmpPath, false, true); err != nil {
		return err
	}
	if err := publishInitializedFile(tmpPath, resolvedPath); err != nil {
		return err
	}
	// Best-effort post-publish manifest creation. If the manifest cannot
	// be written after the DB is validly published, Init still reports success; the manifest stays absent and Open reports Absent/unverified.
	if meta, mErr := buildIntegrityManifestFromFile(ctx, resolvedPath); mErr == nil {
		_ = writeIntegrityManifest(resolvedPath, meta)
	}
	// The finalized store exists and is valid at resolvedPath after publish.
	// Post-publish cleanup (temp removal via the deferred cleanupTmp, lock
	// close) is best-effort and must never turn a successful init into an error
	// claiming init failed while a valid store exists.
	cleanupDirs = false
	releaseLock = false
	_ = lock.close()
	// cleanupTmp remains true so the deferred best-effort cleanup removes the
	// temporary hard-link name and any temporary sidecars (ignoring errors).
	return nil
}

// initTempToken derives a deterministic 128-bit filename token for a resolved
// datastore path. It is a naming/isolation token for temporary files, not a
// secret or authenticator.
func initTempToken(resolvedPath string) string {
	key := resolvedPath
	if runtime.GOOS == "windows" {
		key = strings.ToLower(key)
	}
	sum := sha256.Sum256([]byte("1api-init-temp-v1\x00" + key))
	return fmt.Sprintf("%x", sum[:16])
}

func initTempPrefix(resolvedPath string) string {
	return ".1api-init-" + initTempToken(resolvedPath) + "-"
}

func initTempPattern(resolvedPath string) string {
	return initTempPrefix(resolvedPath) + "*.tmp"
}

// hasInitTempToken reports whether name starts with a tokenized
// `.1api-init-<32-hex-token>-` prefix used by current Init temporary files.
// Untokenized names are legacy leftovers from earlier versions.
func hasInitTempToken(name string) bool {
	const prefix = ".1api-init-"
	if !strings.HasPrefix(name, prefix) {
		return false
	}
	rest := name[len(prefix):]
	if len(rest) < 33 || rest[32] != '-' {
		return false
	}
	for i := 0; i < 32; i++ {
		c := rest[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// cleanupStaleInitTempFiles best-effort removes leftover tokenized temporary
// files (and their -wal/-shm sidecars) for this datastore target, plus legacy
// untokenized `.1api-init-*.tmp*` leftovers from prior versions. It is called
// only while holding this datastore's process lock; temporary files carrying
// another target's token are never removed so a concurrent Init for a
// different filename in the same directory cannot delete another active Init's
// temporary database.
func cleanupStaleInitTempFiles(parent, resolvedPath string) {
	entries, err := os.ReadDir(parent)
	if err != nil {
		return
	}
	ownPrefix := initTempPrefix(resolvedPath)
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, ".1api-init-") {
			continue
		}
		if !strings.HasPrefix(name, ownPrefix) && hasInitTempToken(name) {
			// Tokenized temp belonging to a different datastore target
			// (possibly another active Init in the same directory).
			continue
		}
		if strings.HasSuffix(name, ".tmp") || strings.HasSuffix(name, ".tmp-wal") || strings.HasSuffix(name, ".tmp-shm") {
			_ = os.Remove(filepath.Join(parent, name))
		}
	}
}

// ensureDataDirForInit verifies the resolved data directory or creates missing
// data-directory components with owner-only (0700) permissions on a
// best-effort basis (POSIX mode; Windows ACL remains operator responsibility).
// It returns created directories in creation order for cleanup on failure.
func ensureDataDirForInit(absPath, resolvedPath string) (created []string, err error) {
	parent := filepath.Dir(resolvedPath)
	info, lerr := os.Lstat(parent)
	if lerr == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return nil, fmt.Errorf("%w: data directory path is not a directory", ErrInvalidConfig)
		}
		if err := verifyDataDirPermissions(parent); err != nil {
			return nil, err
		}
		return nil, nil
	}
	if !errors.Is(lerr, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: stat data directory", ErrStoreIO)
	}

	var missing []string
	for cur := parent; ; {
		if _, serr := os.Lstat(cur); serr == nil {
			break
		} else if !errors.Is(serr, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: stat data directory", ErrStoreIO)
		}
		missing = append(missing, cur)
		next := filepath.Dir(cur)
		if next == cur {
			break
		}
		cur = next
	}
	for i := len(missing) - 1; i >= 0; i-- {
		if mkErr := os.Mkdir(missing[i], 0o700); mkErr != nil {
			return created, fmt.Errorf("%w: create data directory", ErrStoreIO)
		}
		created = append(created, missing[i])
	}
	if err := verifyResolvedPath(absPath, resolvedPath); err != nil {
		return created, err
	}
	if err := checkFilesystem(resolvedPath); err != nil {
		return created, err
	}
	if err := verifyDataDirPermissions(parent); err != nil {
		return created, err
	}
	return created, nil
}

func removeCreatedDirs(created []string) {
	for i := len(created) - 1; i >= 0; i-- {
		_ = os.Remove(created[i])
	}
}

// checkInitTarget refuses Init when the datastore already exists (any type),
// when sidecar state exists, or when other 1Key state is present.
func checkInitTarget(resolvedPath string) error {
	info, err := os.Lstat(resolvedPath)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: refusing symlinked datastore path", ErrInvalidConfig)
		}
		if info.IsDir() {
			return fmt.Errorf("%w: datastore path is a directory", ErrInvalidConfig)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: datastore path is not a regular file", ErrInvalidConfig)
		}
		return fmt.Errorf("%w: datastore already exists; refusing to initialize over existing data", ErrStoreAlreadyInitialized)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: stat datastore path", ErrStoreIO)
	}
	otherState, err := detectOtherState(filepath.Dir(resolvedPath))
	if err != nil {
		return err
	}
	if otherState {
		return fmt.Errorf("%w: other 1API state (audit/key material) already exists; refusing to initialize", ErrStoreAlreadyInitialized)
	}
	orphan, err := hasOrphanDatastoreSidecars(resolvedPath)
	if err != nil {
		return err
	}
	if orphan {
		return fmt.Errorf("%w: datastore sidecar state already exists; refusing to initialize", ErrStoreAlreadyInitialized)
	}
	return nil
}

// initializeNewDatabase creates the temporary SQLite database with the store
// baseline configuration, 1Key application-id marker and quick_check, ensures
// it is checkpointed into the main file, and closes it cleanly.
func initializeNewDatabase(ctx context.Context, path string, busyTimeout time.Duration) error {
	db, err := sql.Open(sqliteDriverName, buildDSN(path, busyTimeout))
	if err != nil {
		return fmt.Errorf("%w: initialize temporary datastore", ErrStoreIO)
	}
	closed := false
	defer func() {
		if !closed {
			_ = db.Close()
		}
	}()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	db.SetConnMaxIdleTime(0)

	s := &Store{path: path, busyTimeout: busyTimeout, db: db}
	if err := s.configureBaseline(ctx); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, fmt.Sprintf("PRAGMA application_id = %d", storeApplicationID)); err != nil {
		return fmt.Errorf("%w: set datastore init marker", ErrStoreIO)
	}
	if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `CREATE TABLE _1api_store_meta (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			format_version INTEGER NOT NULL CHECK (format_version >= 1),
			schema_version INTEGER NOT NULL CHECK (schema_version >= 0)
		)`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `CREATE TABLE _1api_schema_migrations (
			version INTEGER PRIMARY KEY CHECK (version >= 1),
			name TEXT NOT NULL,
			applied_at TEXT NOT NULL
		)`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO _1api_store_meta(id, format_version, schema_version) VALUES (1, ?, 0)`, storeFormatVersion)
		return err
	}); err != nil {
		return fmt.Errorf("%w: initialize datastore schema metadata", ErrStoreIO)
	}
	if err := migrateDatabase(ctx, db, defaultStoreMigrations); err != nil {
		return err
	}
	if err := s.initialize(ctx); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		return fmt.Errorf("%w: checkpoint temporary datastore", ErrStoreIO)
	}
	if err := db.Close(); err != nil {
		return fmt.Errorf("%w: close temporary datastore", ErrStoreIO)
	}
	closed = true
	for _, sidecar := range []string{path + "-wal", path + "-shm"} {
		if err := os.Remove(sidecar); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: clean temporary datastore sidecar", ErrStoreIO)
		}
	}
	return nil
}

// publishInitializedFile atomically publishes the fully initialized temporary
// database under finalPath without overwriting an existing file. A hard link
// fails atomically if finalPath already exists on the supported local
// filesystems. The caller's deferred cleanup removes the temporary name
// best-effort after publish so cleanup failure cannot report a failed init
// while a valid finalized store exists.
func publishInitializedFile(tmpPath, finalPath string) error {
	if err := os.Link(tmpPath, finalPath); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%w: datastore already exists; refusing to initialize over existing data", ErrStoreAlreadyInitialized)
		}
		if _, statErr := os.Lstat(finalPath); statErr == nil {
			return fmt.Errorf("%w: datastore already exists; refusing to initialize over existing data", ErrStoreAlreadyInitialized)
		}
		return fmt.Errorf("%w: publish initialized datastore", ErrStoreIO)
	}
	return nil
}
