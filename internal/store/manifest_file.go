package store

// Manifest lifecycle helpers: DB file inspection/verification, Init/
// Open/Close/Migrate hooks, sidecar layout checks and explicit operator
// rebuild. All errors are static typed fail-closed errors (no paths, no raw
// SQLite diagnostics).

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
)

// openMainDBInspected opens the resolved main DB with a no-follow handle,
// validates its SQLite header/size via the header parser and returns the
// open handle plus derived metadata. It never modifies the file.
func openMainDBInspected(dbPath string) (*os.File, int, int64, int64, error) {
	f, err := openExistingFileNoFollow(dbPath)
	if err != nil {
		if errors.Is(err, ErrStoreReadOnly) {
			return nil, 0, 0, 0, fmt.Errorf("%w: open datastore for integrity manifest", ErrStoreReadOnly)
		}
		if errors.Is(err, ErrInvalidConfig) {
			return nil, 0, 0, 0, fmt.Errorf("%w: datastore path is not a regular file", ErrInvalidConfig)
		}
		return nil, 0, 0, 0, fmt.Errorf("%w: open datastore for integrity manifest", ErrStoreIO)
	}
	closeOnErr := true
	defer func() {
		if closeOnErr {
			_ = f.Close()
		}
	}()
	fi, err := f.Stat()
	if err != nil {
		return nil, 0, 0, 0, fmt.Errorf("%w: stat datastore file", ErrStoreIO)
	}
	if !fi.Mode().IsRegular() {
		return nil, 0, 0, 0, fmt.Errorf("%w: datastore path is not a regular file", ErrInvalidConfig)
	}
	size := fi.Size()
	if size < sqliteHeaderSize {
		return nil, 0, 0, 0, fmt.Errorf("%w: datastore file is truncated or unreadable", ErrStoreCorrupt)
	}
	header := make([]byte, sqliteHeaderSize)
	if _, err := f.ReadAt(header, 0); err != nil {
		return nil, 0, 0, 0, fmt.Errorf("%w: datastore header is truncated or unreadable", ErrStoreCorrupt)
	}
	pageSize, notInitialized, detail := parseSQLiteHeader(header, size)
	if detail != "" || notInitialized {
		return nil, 0, 0, 0, fmt.Errorf("%w: datastore is not valid for integrity verification", ErrStoreCorrupt)
	}
	pageCount := size / int64(pageSize)
	if pageCount < 1 || pageCount > int64(maxSQLitePageNo) {
		return nil, 0, 0, 0, fmt.Errorf("%w: datastore size metadata is invalid", ErrStoreCorrupt)
	}
	closeOnErr = false
	return f, pageSize, pageCount, size, nil
}

func checkMainDBTrailingByte(f *os.File, size int64) (bool, error) {
	var extra [1]byte
	n, err := f.ReadAt(extra[:], size)
	if n != 0 {
		return true, nil
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return false, fmt.Errorf("%w: read datastore end for integrity manifest", ErrStoreIO)
	}
	return false, nil
}

func buildIntegrityManifestFromFile(ctx context.Context, dbPath string) (integrityManifest, error) {
	var zero integrityManifest
	f, pageSize, pageCount, size, err := openMainDBInspected(dbPath)
	if err != nil {
		return zero, err
	}
	defer func() { _ = f.Close() }()
	meta := integrityManifest{
		FormatVersion: integrityManifestFormatVersion,
		Algorithm:     integrityManifestAlgorithm,
		PageSize:      pageSize,
		PageCount:     pageCount,
		DBSizeBytes:   size,
	}
	sum, err := hashIntegrityPayload(ctx, meta, f, size)
	if err != nil {
		return zero, err
	}
	changed, err := checkMainDBTrailingByte(f, size)
	if err != nil {
		return zero, err
	}
	if changed {
		return zero, fmt.Errorf("%w: datastore changed while generating integrity manifest", ErrStoreIO)
	}
	meta.Digest = sum
	return meta, nil
}

func verifyMainDBAgainstManifest(ctx context.Context, dbPath string, meta integrityManifest) error {
	f, pageSize, pageCount, size, err := openMainDBInspected(dbPath)
	if err != nil {
		if errors.Is(err, ErrStoreCorrupt) {
			return manifestMetadataMismatchError()
		}
		return err
	}
	defer func() { _ = f.Close() }()
	if meta.FormatVersion != integrityManifestFormatVersion || meta.Algorithm != integrityManifestAlgorithm ||
		meta.PageSize != pageSize || meta.PageCount != pageCount || meta.DBSizeBytes != size {
		return manifestMetadataMismatchError()
	}
	sum, err := hashIntegrityPayload(ctx, meta, f, size)
	if err != nil {
		return err
	}
	changed, err := checkMainDBTrailingByte(f, size)
	if err != nil {
		return err
	}
	if changed {
		return fmt.Errorf("%w: datastore changed during integrity verification", ErrStoreIntegrityMismatch)
	}
	if !digestEqual(sum, meta.Digest) {
		return manifestDigestMismatchError()
	}
	return nil
}

func mainDBSizeForStatus(dbPath string, pageSize int) (int64, int64, error) {
	info, err := os.Lstat(dbPath)
	if err != nil {
		return 0, 0, fmt.Errorf("%w: stat datastore file", ErrStoreIO)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return 0, 0, fmt.Errorf("%w: datastore path is not a regular file", ErrInvalidConfig)
	}
	size := info.Size()
	if pageSize <= 0 || size <= 0 || size%int64(pageSize) != 0 {
		return 0, 0, fmt.Errorf("%w: datastore size metadata is invalid", ErrStoreCorrupt)
	}
	return size / int64(pageSize), size, nil
}

// evaluateIntegrityManifestAtOpen runs under the process lock, after the
// database and WAL files were checked and before SQLite opens them. With a
// non-empty WAL the check is skipped, since the main file is then not up to
// date. A -journal alone does not skip it: these stores use WAL mode only.
func evaluateIntegrityManifestAtOpen(ctx context.Context, resolvedPath string, pageSize int) (IntegrityManifestStatus, error) {
	var status IntegrityManifestStatus
	walInfo, err := os.Lstat(resolvedPath + "-wal")
	if err == nil {
		if walInfo.Mode()&os.ModeSymlink != 0 || !walInfo.Mode().IsRegular() {
			return status, fmt.Errorf("%w: WAL path is not a regular file", ErrStoreCorrupt)
		}
		if walInfo.Size() > 0 {
			pageCount, size, merr := mainDBSizeForStatus(resolvedPath, pageSize)
			if merr != nil {
				return status, merr
			}
			return IntegrityManifestStatus{
				State:       IntegrityManifestSkippedWAL,
				DBPageSize:  pageSize,
				DBPageCount: pageCount,
				DBSizeBytes: size,
			}, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return status, fmt.Errorf("%w: inspect datastore WAL state", ErrStoreIO)
	}

	manifestPath := integrityManifestPath(resolvedPath)
	meta, present, err := readIntegrityManifestStrict(manifestPath)
	if err != nil {
		return status, err
	}
	if !present {
		pageCount, size, merr := mainDBSizeForStatus(resolvedPath, pageSize)
		if merr != nil {
			return status, merr
		}
		return IntegrityManifestStatus{
			State:       IntegrityManifestAbsent,
			DBPageSize:  pageSize,
			DBPageCount: pageCount,
			DBSizeBytes: size,
		}, nil
	}
	if err := verifyMainDBAgainstManifest(ctx, resolvedPath, meta); err != nil {
		return status, err
	}
	return IntegrityManifestStatus{
		State:         IntegrityManifestVerified,
		FormatVersion: meta.FormatVersion,
		Algorithm:     meta.Algorithm,
		DBPageSize:    meta.PageSize,
		DBPageCount:   meta.PageCount,
		DBSizeBytes:   meta.DBSizeBytes,
	}, nil
}

func hasNonEmptyCloseSidecars(dbPath string) (bool, error) {
	for _, suffix := range []string{"-wal", "-journal"} {
		info, err := os.Lstat(dbPath + suffix)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, fmt.Errorf("%w: inspect datastore sidecar state", ErrStoreIO)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return false, fmt.Errorf("%w: datastore sidecar state is not a regular file", ErrStoreIO)
		}
		if info.Size() > 0 {
			return true, nil
		}
	}
	return false, nil
}

// writeManifestAfterClose refreshes the manifest after a successful DB close
// only when the main DB is finalized with no non-empty WAL/journal sidecars.
func writeManifestAfterClose(ctx context.Context, dbPath string) error {
	skip, err := hasNonEmptyCloseSidecars(dbPath)
	if err != nil {
		return fmt.Errorf("%w: datastore integrity manifest could not be written", ErrStoreIO)
	}
	if skip {
		return nil
	}
	meta, err := buildIntegrityManifestFromFile(ctx, dbPath)
	if err != nil {
		return fmt.Errorf("%w: datastore integrity manifest could not be computed", ErrStoreIO)
	}
	if err := writeIntegrityManifest(dbPath, meta); err != nil {
		return fmt.Errorf("%w: datastore integrity manifest could not be written", ErrStoreIO)
	}
	return nil
}
