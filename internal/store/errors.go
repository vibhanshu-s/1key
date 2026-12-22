package store

import (
	"context"
	"errors"
	"fmt"
)

// Sentinel errors returned by the embedded store. Every non-nil error means
// the caller must deny the request (fail closed). Errors never
// contain secret material. Baseline SQLite-mapped/legacy I/O errors may wrap
// SQLite result codes/diagnostics or filesystem errors for diagnosis; T046/
// validation and init fail-closed errors are static typed errors and
// do not embed filesystem paths or raw SQLite diagnostics (see docs/STORE.md).
var (
	ErrInvalidConfig     = errors.New("store: invalid configuration")
	ErrNetworkFilesystem = errors.New("store: network or unverified filesystem is not supported")
	ErrStoreLocked       = errors.New("store: datastore is locked by another process or instance")
	ErrStoreBusy         = errors.New("store: datastore busy or locked (fail closed)")
	ErrStoreReadOnly     = errors.New("store: datastore read-only or permission denied (fail closed)")
	ErrStoreCorrupt      = errors.New("store: datastore corrupt or not a SQLite database (fail closed)")
	// ErrStoreIntegrityMismatch wraps ErrStoreCorrupt for payload integrity
	// manifest mismatch/invalid/symlink/oversize failures.
	ErrStoreIntegrityMismatch     = fmt.Errorf("%w: payload integrity manifest mismatch (fail closed)", ErrStoreCorrupt)
	ErrStoreNotInitialized        = errors.New("store: datastore is not initialized (explicit init required; fail closed)")
	ErrStoreAlreadyInitialized    = errors.New("store: datastore or 1API state already exists; refusing to initialize (fail closed)")
	ErrStoreStateWithoutDatastore = errors.New("store: other 1API state exists without a datastore; refusing to open or initialize over existing state (fail closed)")
	ErrStoreIO                    = errors.New("store: datastore I/O or ambiguous failure (fail closed)")
	ErrConfigNotApplied           = errors.New("store: required baseline configuration was not applied (fail closed)")
	ErrSQLiteVersionUnsupported   = errors.New("store: sqlite version is below the required minimum")
	ErrStoreClosed                = errors.New("store: datastore is closed")

	ErrStoreSchemaMissing           = errors.New("store: required schema metadata is missing (fail closed)")
	ErrStoreSchemaUnsupported       = errors.New("store: schema or format version is unsupported (fail closed)")
	ErrStoreSchemaNewer             = errors.New("store: schema version is newer than this build supports (fail closed)")
	ErrStoreSchemaMigrationRequired = errors.New("store: schema migration is required; run explicit migrate (fail closed)")
	ErrStoreSchemaInvalid           = errors.New("store: schema migration ledger is inconsistent or incomplete (fail closed)")
	ErrStoreMigrationFailed         = errors.New("store: schema migration failed and was rolled back (fail closed)")
)

var storeSentinels = []error{
	ErrInvalidConfig,
	ErrNetworkFilesystem,
	ErrStoreLocked,
	ErrStoreBusy,
	ErrStoreReadOnly,
	ErrStoreCorrupt,
	ErrStoreIntegrityMismatch,
	ErrStoreNotInitialized,
	ErrStoreAlreadyInitialized,
	ErrStoreStateWithoutDatastore,
	ErrStoreIO,
	ErrConfigNotApplied,
	ErrSQLiteVersionUnsupported,
	ErrStoreClosed,
	ErrStoreSchemaMissing,
	ErrStoreSchemaUnsupported,
	ErrStoreSchemaNewer,
	ErrStoreSchemaMigrationRequired,
	ErrStoreSchemaInvalid,
	ErrStoreMigrationFailed,
}

// mapError converts any error from the database layer into a fail-closed
// store sentinel. Unknown errors map to ErrStoreIO so callers cannot mistake an
// unclassified failure for success or a retryable condition.
func mapError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w: operation canceled or timed out: %v", ErrStoreIO, err)
	}
	var coded interface{ Code() int }
	if errors.As(err, &coded) {
		return fmt.Errorf("%w: %v", mapSQLiteCode(coded.Code()), err)
	}
	return fmt.Errorf("%w: %v", ErrStoreIO, err)
}

// mapCallbackError maps errors returned by a WriteTx callback through the
// same fail-closed mapping while preserving existing store sentinels (direct
// or wrapped) unchanged.
func mapCallbackError(err error) error {
	if err == nil {
		return nil
	}
	for _, sentinel := range storeSentinels {
		if errors.Is(err, sentinel) {
			return err
		}
	}
	return mapError(err)
}

// mapSQLiteCode maps a primary or extended SQLite result code to a
// fail-closed store sentinel. Extended codes share the low byte with their
// primary code.
func mapSQLiteCode(code int) error {
	switch code & 0xff {
	case 5, 6: // SQLITE_BUSY, SQLITE_LOCKED
		return ErrStoreBusy
	case 3, 8: // SQLITE_PERM, SQLITE_READONLY
		return ErrStoreReadOnly
	case 11, 26: // SQLITE_CORRUPT, SQLITE_NOTADB
		return ErrStoreCorrupt
	default: // SQLITE_IOERR, SQLITE_FULL, SQLITE_CANTOPEN, SQLITE_NOMEM, unknown, ...
		return ErrStoreIO
	}
}
