package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"
)

const (
	sqliteDriverName = "sqlite"

	// DefaultBusyTimeout is used when Config.BusyTimeout is zero.
	DefaultBusyTimeout = 5 * time.Second
	// MaxBusyTimeout bounds the configured busy timeout. On expiry SQLite
	// returns SQLITE_BUSY and the store fails closed:
	// ErrStoreBusy.
	MaxBusyTimeout = 30 * time.Second
)

// Config configures the embedded SQLite store.
//
// Path is a filesystem path to the database file. In-memory and URI DSN paths
// are rejected: there is no silent fallback to memory or another store. BusyTimeout must be a whole number of milliseconds between 1ms
// and MaxBusyTimeout; zero selects DefaultBusyTimeout.
type Config struct {
	Path        string
	BusyTimeout time.Duration
	// RecoverCrash lets Open continue after the program was killed: what an
	// unfinished transaction left in the WAL is cut off, and the integrity
	// manifest is used up by each Open, so that only a clean Close leaves one
	// (one that a crash made out of date would refuse a good datastore). By
	// default all of that is refused.
	RecoverCrash bool
}

func (c Config) normalized() (Config, error) {
	if strings.TrimSpace(c.Path) == "" {
		return Config{}, fmt.Errorf("%w: path is required", ErrInvalidConfig)
	}
	if strings.ContainsRune(c.Path, 0) {
		return Config{}, fmt.Errorf("%w: path contains NUL", ErrInvalidConfig)
	}
	lower := strings.ToLower(c.Path)
	if strings.Contains(lower, ":memory:") || strings.Contains(lower, "mode=memory") || strings.HasPrefix(lower, "file:") {
		return Config{}, fmt.Errorf("%w: in-memory and URI datastores are not supported", ErrInvalidConfig)
	}
	if strings.ContainsAny(c.Path, "?#") {
		return Config{}, fmt.Errorf("%w: path must not contain '?' or '#'", ErrInvalidConfig)
	}
	if c.BusyTimeout == 0 {
		c.BusyTimeout = DefaultBusyTimeout
	}
	if c.BusyTimeout < time.Millisecond || c.BusyTimeout > MaxBusyTimeout {
		return Config{}, fmt.Errorf("%w: busy timeout must be between %s and %s", ErrInvalidConfig, time.Millisecond, MaxBusyTimeout)
	}
	if c.BusyTimeout%time.Millisecond != 0 {
		return Config{}, fmt.Errorf("%w: busy timeout must be a whole number of milliseconds", ErrInvalidConfig)
	}
	return c, nil
}

// Store is an open embedded SQLite datastore. It holds an exclusive
// OS-level process lock for its lifetime and serializes all database access
// through a single connection (MaxOpenConns=1).
type Store struct {
	path          string
	busyTimeout   time.Duration
	sqliteVersion string
	schemaVersion atomic.Int64
	manifestState IntegrityManifestStatus
	db            *sql.DB
	lock          *processLock
	closed        atomic.Bool

	closeMu       sync.Mutex
	closeDone     bool
	closeErr      error
	closeDatabase func() error
}

// Open validates the configuration, refuses network filesystems, resolves
// symlinks/junctions before checking the filesystem, verifies the data
// directory and pre-validates the existing datastore/WAL without creating or
// modifying files, acquires the exclusive process lock, opens SQLite with WAL
// + synchronous=FULL + bounded busy_timeout + immediate transactions, checks
// the runtime sqlite_version(), verifies that the required baseline
// configuration is actually applied, verifies the explicit init marker,
// runs PRAGMA quick_check, and re-verifies the resolved path/filesystem after
// opening. Open never creates a new database or initializes a datastore: a
// missing, zero-length, truncated, corrupt or uninitialized datastore fails
// closed with a typed error (ErrStoreNotInitialized, ErrStoreCorrupt or
// ErrStoreStateWithoutDatastore). Any failure returns a fail-closed error and
// leaves no resources open.
func Open(ctx context.Context, cfg Config) (*Store, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cfg, err := cfg.normalized()
	if err != nil {
		return nil, err
	}
	if looksLikeUNCPath(cfg.Path) {
		return nil, fmt.Errorf("%w: UNC/network path rejected", ErrNetworkFilesystem)
	}
	absPath, err := filepath.Abs(cfg.Path)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve datastore path", ErrInvalidConfig)
	}

	// Refuse a symlinked database file itself; symlinked parent directories
	// are resolved to their target and checked against that target instead.
	if info, lerr := os.Lstat(absPath); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: refusing symlinked datastore path", ErrInvalidConfig)
	} else if lerr != nil && !errors.Is(lerr, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: stat datastore path", ErrStoreIO)
	}

	resolvedPath, err := resolveDatastorePath(absPath)
	if err != nil {
		return nil, err
	}
	if looksLikeUNCPath(resolvedPath) {
		return nil, fmt.Errorf("%w: resolved UNC/network path rejected", ErrNetworkFilesystem)
	}
	if err := checkFilesystem(resolvedPath); err != nil {
		return nil, err
	}
	parent := filepath.Dir(resolvedPath)
	parentInfo, perr := os.Stat(parent)
	if perr != nil {
		return nil, fmt.Errorf("%w: stat data directory", ErrStoreIO)
	}
	if !parentInfo.IsDir() {
		return nil, fmt.Errorf("%w: data directory path is not a directory", ErrInvalidConfig)
	}
	if err := verifyDataDirPermissions(parent); err != nil {
		return nil, err
	}
	otherState, err := detectOtherState(parent)
	if err != nil {
		return nil, err
	}

	// Pre-validate the main database read-only BEFORE acquiring the process
	// lock or opening SQLite, so a refused Open creates/modifies no files when
	// the datastore is missing, zero-length, truncated, corrupt or has an
	// invalid init marker. WAL validation happens under the process lock so a
	// second concurrent Open fails closed as ErrStoreLocked first.
	if _, err := validateDatastoreFile(resolvedPath, otherState, false, cfg.RecoverCrash); err != nil {
		return nil, err
	}

	lockPath := resolvedPath + ".lock"
	_, lockStatErr := os.Lstat(lockPath)
	lockExisted := lockStatErr == nil
	lock, err := acquireProcessLock(lockPath)
	if err != nil {
		return nil, err
	}
	releaseLock := true
	defer func() {
		if releaseLock {
			// The DB handle (if opened) is closed by its later-registered
			// defer before this runs. On a refused Open that newly created the
			// lock file, release the lock first and then best-effort remove the
			// lock path so no new file is left behind; this avoids unlinking a
			// path while the lock handle still holds it. POSIX runtime of this
			// cleanup path is untested here; Windows is covered by tests.
			if err := lock.close(); err == nil && !lockExisted {
				_ = os.Remove(lockPath)
			}
		}
	}()

	// Re-validate the database and WAL under the exclusive process lock to
	// close the race window between pre-validation and lock acquisition /
	// SQLite open. The failure defer removes a lock file newly created by this
	// refused Open so no files are left behind.
	otherState, err = detectOtherState(parent)
	if err != nil {
		return nil, err
	}
	if cfg.RecoverCrash {
		pageSize, err := validateDatastoreFile(resolvedPath, otherState, false, cfg.RecoverCrash)
		if err != nil {
			return nil, err
		}
		if err := repairCrashedWAL(resolvedPath, pageSize); err != nil {
			return nil, err
		}
	}
	pageSize, err := validateDatastoreFile(resolvedPath, otherState, true, cfg.RecoverCrash)
	if err != nil {
		return nil, err
	}
	// Verify a present integrity manifest fail-closed before SQLite opens
	// when no valid non-empty WAL exists; WAL boot skips/reports it and an
	// absent manifest is allowed/reported unverified.
	manifestStatus, err := evaluateIntegrityManifestAtOpen(ctx, resolvedPath, pageSize)
	if cfg.RecoverCrash && errors.Is(err, ErrStoreIntegrityMismatch) && onlyManifestDamaged(ctx, resolvedPath) {
		manifestStatus, err = IntegrityManifestStatus{State: IntegrityManifestAbsent}, nil
	}
	if err != nil {
		return nil, err
	}

	// Enforce owner-only permissions through the no-follow handle only after
	// validation has passed, so refused opens never modify file metadata.
	f, err := openExistingFileNoFollow(resolvedPath)
	if err != nil {
		return nil, err
	}
	if err := secureFilePermissions(f); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("%w: close datastore file", ErrStoreIO)
	}

	db, err := sql.Open(sqliteDriverName, buildDSN(resolvedPath, cfg.BusyTimeout))
	if err != nil {
		return nil, fmt.Errorf("%w: open datastore", ErrStoreIO)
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
		path:          resolvedPath,
		busyTimeout:   cfg.BusyTimeout,
		manifestState: manifestStatus,
		db:            db,
		lock:          lock,
		closeDatabase: db.Close,
	}
	if err := s.initialize(ctx); err != nil {
		return nil, err
	}
	if err := verifyResolvedPath(absPath, resolvedPath); err != nil {
		return nil, err
	}
	if cfg.RecoverCrash {
		if err := removeIntegrityManifest(resolvedPath); err != nil {
			return nil, err
		}
	}
	releaseLock = false
	closeDB = false
	return s, nil
}

// verifyResolvedPath re-resolves the original path after the database file
// exists and re-checks the filesystem, failing closed if path resolution
// changed during Open or now points at a network/unverified filesystem.
func verifyResolvedPath(originalAbsPath, resolvedPath string) error {
	current, err := resolveDatastorePath(originalAbsPath)
	if err != nil {
		return fmt.Errorf("%w: re-verify datastore path after open: %v", ErrStoreIO, err)
	}
	if looksLikeUNCPath(current) {
		return fmt.Errorf("%w: resolved path became UNC/network path after open", ErrNetworkFilesystem)
	}
	if !samePath(current, resolvedPath) {
		return fmt.Errorf("%w: datastore path resolution changed during open", ErrStoreIO)
	}
	if err := checkFilesystem(current); err != nil {
		return err
	}
	return nil
}

// configureBaseline verifies the runtime sqlite_version() and required
// WAL + synchronous=FULL + bounded busy_timeout baseline configuration, and
// forces a schema-header read so corrupt or non-SQLite files fail closed.
func (s *Store) configureBaseline(ctx context.Context) error {
	var version string
	if err := s.db.QueryRowContext(ctx, "SELECT sqlite_version()").Scan(&version); err != nil {
		return mapError(err)
	}
	if err := checkSQLiteVersion(version); err != nil {
		return err
	}
	s.sqliteVersion = version

	var journalMode string
	if err := s.db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journalMode); err != nil {
		return mapError(err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		return fmt.Errorf("%w: journal_mode=%q, required \"wal\"", ErrConfigNotApplied, journalMode)
	}

	var synchronous int
	if err := s.db.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&synchronous); err != nil {
		return mapError(err)
	}
	if synchronous != 2 { // FULL
		return fmt.Errorf("%w: synchronous=%d, required 2 (FULL)", ErrConfigNotApplied, synchronous)
	}

	var busyTimeoutMS int
	if err := s.db.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busyTimeoutMS); err != nil {
		return mapError(err)
	}
	if want := int(s.busyTimeout / time.Millisecond); busyTimeoutMS != want {
		return fmt.Errorf("%w: busy_timeout=%dms, required %dms", ErrConfigNotApplied, busyTimeoutMS, want)
	}

	// Foreign-key enforcement is required for the vault schema composite FKs
	// (vault_credentials.active_version and vault_upstream_revocations). It is
	// a per-connection setting and must actually be enabled on the single
	// writer connection.
	var foreignKeys int
	if err := s.db.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&foreignKeys); err != nil {
		return mapError(err)
	}
	if foreignKeys != 1 {
		return fmt.Errorf("%w: foreign_keys=%d, required 1", ErrConfigNotApplied, foreignKeys)
	}

	// Force a schema-header read so corrupt or non-SQLite files fail closed
	// at Open instead of surfacing later on the enforcement path.
	var schemaVersion int
	if err := s.db.QueryRowContext(ctx, "PRAGMA schema_version").Scan(&schemaVersion); err != nil {
		return mapError(err)
	}
	return nil
}

// initialize verifies baseline configuration, runs PRAGMA quick_check,
// verifies the explicit store.Init application-id marker and validates the
// explicit schema version metadata and migration ledger. It never migrates: an
// older schema fails closed with ErrStoreSchemaMigrationRequired until an
// explicit Migrate is run. Full integrity_check remains available on demand
// through Store.IntegrityCheck.
func (s *Store) initialize(ctx context.Context) error {
	if err := s.configureBaseline(ctx); err != nil {
		return err
	}
	if err := s.runIntegrityPragma(ctx, "PRAGMA quick_check", "quick_check"); err != nil {
		return err
	}
	var appID int64
	if err := s.db.QueryRowContext(ctx, "PRAGMA application_id").Scan(&appID); err != nil {
		return sanitizeIntegrityError(err, "application_id check")
	}
	if uint32(appID) != storeApplicationID {
		return fmt.Errorf("%w: datastore is not an explicitly initialized 1API store", ErrStoreNotInitialized)
	}
	state, err := validateStoreSchemaLatest(ctx, s.db, defaultStoreMigrations)
	if err != nil {
		return err
	}
	s.schemaVersion.Store(state.schemaVersion)
	return nil
}

// IntegrityCheck runs a full SQLite PRAGMA integrity_check on demand against
// the open store. It returns nil only when SQLite reports exactly "ok";
// otherwise it fails closed with ErrStoreCorrupt (or ErrStoreClosed if the
// store is closed). Cost is proportional to database size; Open uses the faster
// PRAGMA quick_check plus structural DB/WAL pre-validation instead.
func (s *Store) IntegrityCheck(ctx context.Context) error {
	if s == nil || s.db == nil || s.closed.Load() {
		return ErrStoreClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return s.runIntegrityPragma(ctx, "PRAGMA integrity_check", "integrity_check")
}

// CheckIntegrity is an alias for IntegrityCheck (full PRAGMA integrity_check
// on demand, fail-closed).
func (s *Store) CheckIntegrity(ctx context.Context) error {
	return s.IntegrityCheck(ctx)
}

// Snapshot writes a consistent, compact copy of the open datastore to path,
// which must not exist yet.
func (s *Store) Snapshot(ctx context.Context, path string) error {
	if s == nil || s.db == nil || s.closed.Load() {
		return ErrStoreClosed
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: snapshot target exists", ErrInvalidConfig)
	}
	if _, err := s.db.ExecContext(ctx, "VACUUM INTO ?", path); err != nil {
		return mapError(err)
	}
	return nil
}

func (s *Store) runIntegrityPragma(ctx context.Context, pragma, label string) error {
	rows, err := s.db.QueryContext(ctx, pragma)
	if err != nil {
		return sanitizeIntegrityError(err, label)
	}
	defer rows.Close()
	count := 0
	first := ""
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			return fmt.Errorf("%w: datastore %s could not be read", ErrStoreCorrupt, label)
		}
		if count == 0 {
			first = line
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return sanitizeIntegrityError(err, label)
	}
	if count == 1 && first == "ok" {
		return nil
	}
	return fmt.Errorf("%w: datastore %s reported integrity violations", ErrStoreCorrupt, label)
}

// sanitizeIntegrityError maps an integrity-check query error to a static
// fail-closed store error without embedding raw SQLite diagnostics/paths.
func sanitizeIntegrityError(err error, label string) error {
	if err == nil {
		return nil
	}
	mapped := mapError(err)
	if errors.Is(mapped, ErrStoreCorrupt) {
		return fmt.Errorf("%w: datastore %s failed", ErrStoreCorrupt, label)
	}
	if errors.Is(mapped, ErrStoreReadOnly) {
		return fmt.Errorf("%w: datastore %s failed", ErrStoreReadOnly, label)
	}
	if errors.Is(mapped, ErrStoreBusy) {
		return fmt.Errorf("%w: datastore %s failed", ErrStoreBusy, label)
	}
	return fmt.Errorf("%w: datastore %s failed", ErrStoreIO, label)
}

func buildDSN(absPath string, busyTimeout time.Duration) string {
	slashPath := filepath.ToSlash(absPath)
	if !strings.HasPrefix(slashPath, "/") {
		slashPath = "/" + slashPath
	}
	u := &url.URL{Scheme: "file", Path: slashPath}
	q := url.Values{}
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "synchronous(FULL)")
	q.Add("_pragma", fmt.Sprintf("busy_timeout(%d)", busyTimeout.Milliseconds()))
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_txlock", "immediate")
	u.RawQuery = q.Encode()
	return u.String()
}

// WriteTx runs fn inside a BEGIN IMMEDIATE transaction on the single writer
// connection. Callback errors are mapped through the fail-closed error mapping
// (existing store sentinels pass through unchanged). Commit failure, rollback
// or any error returned by fn means the caller must fail closed. With
// _txlock=immediate the driver issues BEGIN IMMEDIATE for BeginTx.
func (s *Store) WriteTx(ctx context.Context, fn func(*sql.Tx) error) error {
	if s == nil || s.db == nil || s.closed.Load() {
		return ErrStoreClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if fn == nil {
		return fmt.Errorf("%w: nil transaction function", ErrInvalidConfig)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return mapError(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if err := fn(tx); err != nil {
		return mapCallbackError(err)
	}
	if err := tx.Commit(); err != nil {
		return mapError(err)
	}
	committed = true
	return nil
}

// Path returns the resolved absolute datastore path.
func (s *Store) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

// SQLiteVersion returns the runtime sqlite_version() verified at Open.
func (s *Store) SQLiteVersion() string {
	if s == nil {
		return ""
	}
	return s.sqliteVersion
}

// SchemaVersion returns the validated application schema version of the store
// at Open. It is CurrentSchemaVersion for stores opened by this build.
func (s *Store) SchemaVersion() int {
	if s == nil {
		return 0
	}
	return int(s.schemaVersion.Load())
}

// IntegrityManifestStatus returns the manifest verification state from
// the last successful Open (no paths/secrets).
func (s *Store) IntegrityManifestStatus() IntegrityManifestStatus {
	if s == nil {
		return IntegrityManifestStatus{}
	}
	return s.manifestState
}

// Close closes the database and releases the process lock. If closing the
// database fails, the process lock is intentionally retained and the error is
// reported (fail closed; operations are rejected via ErrStoreClosed). A later
// Close may retry and release the lock once the database closes successfully.
// Close is safe to call more than once.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.closeMu.Lock()
	defer s.closeMu.Unlock()
	if s.closeDone {
		return s.closeErr
	}
	s.closed.Store(true)

	dbClosed := false
	if s.db != nil {
		closeFn := s.closeDatabase
		if closeFn == nil {
			closeFn = s.db.Close
		}
		if err := closeFn(); err != nil {
			s.closeErr = fmt.Errorf("%w: close datastore: %v", ErrStoreIO, err)
			return s.closeErr
		}
		dbClosed = true
	}
	var manifestErr error
	if dbClosed && s.path != "" {
		// Refresh the manifest only after a successful DB close and only
		// when no non-empty WAL/journal sidecars remain.
		manifestErr = writeManifestAfterClose(context.Background(), s.path)
	}
	if s.lock != nil {
		if err := s.lock.close(); err != nil {
			s.closeErr = fmt.Errorf("%w: release process lock: %v", ErrStoreIO, err)
			return s.closeErr
		}
	}
	if manifestErr != nil {
		// DB is closed and the lock is released; report ErrStoreIO fail-closed.
		s.closeErr = manifestErr
		s.closeDone = true
		return s.closeErr
	}
	s.closeDone = true
	s.closeErr = nil
	return nil
}
