package store

// Pre-open fail-closed validation for the embedded SQLite datastore.
//
// SQLite treats a zero-length database file as a fresh database and silently
// discards a corrupt or truncated WAL during recovery. R-02 requires the store
// to refuse these states with typed fail-closed errors before SQLite opens the
// database. This file performs read-only structural validation of the main
// database header/file size and the complete WAL (header checksum, frame
// checksums, salts, frame alignment) before SQLite is allowed to open or
// recover it. SQLite's own PRAGMA quick_check and application-id marker check
// run afterwards at Open (see store.go), with a full PRAGMA integrity_check
// exposed on demand via Store.IntegrityCheck.
//
// Validation is deliberately static in its error messages: no filesystem path
// or raw SQLite diagnostic is included in a new fail-closed error.

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	// storeApplicationID marks a SQLite database explicitly created by
	// store.Init ("1API" in ASCII / hex 0x31415049). Open requires it.
	storeApplicationID uint32 = 0x31415049
	// storeFormatVersion is the initial _1api_store_meta format marker.
	storeFormatVersion = 1

	sqliteHeaderMagic = "SQLite format 3\x00"
	minSQLitePageSize = 512
	maxSQLitePageSize = 65536
	sqliteHeaderSize  = 100

	walHeaderSize      = 32
	walFrameHeaderSize = 24
	walFormatVersion   = 3007000
	walMagicLE         = 0x377f0682 // checksums interpreted little-endian
	walMagicBE         = 0x377f0683 // checksums interpreted big-endian
	maxSQLitePageNo    = 0xfffffffe
)

// detectOtherState reports whether 1Key state outside the SQLite datastore
// exists in dataDir: the audit directory (anchors, baseline, roster, retained
// history) or the key-items directory. Any entry or directory named
// audit/keys in the data dir is treated as state so a missing datastore cannot
// be silently recreated over lost anchors or key material.
func detectOtherState(dataDir string) (bool, error) {
	for _, name := range []string{"audit", "keys"} {
		p := filepath.Join(dataDir, name)
		if _, err := os.Lstat(p); err == nil {
			return true, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, fmt.Errorf("%w: inspect 1API data-directory state", ErrStoreIO)
		}
	}
	return false, nil
}

// hasOrphanDatastoreSidecars reports whether WAL/SHM/journal sidecar files
// exist next to a missing main database file. Such sidecars are state that
// must not be silently replaced by a fresh database.
func hasOrphanDatastoreSidecars(dbPath string) (bool, error) {
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Lstat(dbPath + suffix); err == nil {
			return true, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, fmt.Errorf("%w: inspect datastore sidecar state", ErrStoreIO)
		}
	}
	// The integrity manifest is 1Key state as well: a manifest without a
	// main database must not be treated as a fresh install.
	if _, err := os.Lstat(integrityManifestPath(dbPath)); err == nil {
		return true, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("%w: inspect datastore sidecar state", ErrStoreIO)
	}
	return false, nil
}

// datastoreInvalidError builds a static typed corrupt/truncated error. When
// other 1Key state exists the error also wraps ErrStoreStateWithoutDatastore so
// callers can tell that the invalid/missing datastore is not a fresh install.
func datastoreInvalidError(detail string, otherState bool) error {
	if otherState {
		return fmt.Errorf("%w: %w: %s while other 1API state exists; refusing to treat datastore as fresh",
			ErrStoreCorrupt, ErrStoreStateWithoutDatastore, detail)
	}
	return fmt.Errorf("%w: %s", ErrStoreCorrupt, detail)
}

// validateExistingDatastore performs read-only pre-open validation for an
// existing datastore path. It refuses a missing datastore (never creating it),
// path type/symlink problems, zero-length/truncated/corrupt main DB files,
// missing init marker, and corrupt/truncated/zero-length WAL files.
func validateExistingDatastore(resolvedPath string, otherState bool, checkWAL bool) (pageSize int, err error) {
	return validateDatastoreFile(resolvedPath, otherState, checkWAL, false)
}

// validateDatastoreFile is validateExistingDatastore that, with midCheckpoint,
// accepts a main file whose size does not match its header while a WAL with
// contents exists: a program killed while the WAL was being copied into the
// main file leaves that, and the WAL still holds all of it.
func validateDatastoreFile(resolvedPath string, otherState, checkWAL, midCheckpoint bool) (pageSize int, err error) {
	info, err := os.Lstat(resolvedPath)
	if errors.Is(err, os.ErrNotExist) {
		orphan, oerr := hasOrphanDatastoreSidecars(resolvedPath)
		if oerr != nil {
			return 0, oerr
		}
		if otherState || orphan {
			return 0, fmt.Errorf("%w: other 1API state exists without a datastore; refusing to open or recreate over existing state",
				ErrStoreStateWithoutDatastore)
		}
		return 0, fmt.Errorf("%w: datastore file is missing; run explicit init first", ErrStoreNotInitialized)
	}
	if err != nil {
		return 0, fmt.Errorf("%w: stat datastore file", ErrStoreIO)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return 0, fmt.Errorf("%w: refusing symlinked datastore path", ErrInvalidConfig)
	}
	if info.IsDir() {
		return 0, fmt.Errorf("%w: datastore path is a directory", ErrInvalidConfig)
	}
	if !info.Mode().IsRegular() {
		return 0, fmt.Errorf("%w: datastore path is not a regular file", ErrInvalidConfig)
	}

	// Open with the platform no-follow path so a read-only database maps to
	// ErrStoreReadOnly and symlink/reparse paths are refused before validation.
	f, err := openExistingFileNoFollow(resolvedPath)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return 0, fmt.Errorf("%w: stat datastore file", ErrStoreIO)
	}
	size := fi.Size()
	if size == 0 {
		return 0, datastoreInvalidError("datastore file is zero-length", otherState)
	}
	if size < sqliteHeaderSize {
		return 0, datastoreInvalidError("datastore file is truncated (incomplete header)", otherState)
	}
	header := make([]byte, sqliteHeaderSize)
	if _, err := f.ReadAt(header, 0); err != nil {
		return 0, datastoreInvalidError("datastore header is truncated or unreadable", otherState)
	}
	pageSize, notInitialized, detail := parseSQLiteHeader(header, size)
	if detail == sizeMismatch && midCheckpoint {
		if wal, werr := os.Lstat(resolvedPath + "-wal"); werr == nil && wal.Size() > walHeaderSize {
			detail = ""
			notInitialized = binary.BigEndian.Uint32(header[68:72]) != storeApplicationID
		}
	}
	if detail != "" {
		return 0, datastoreInvalidError(detail, otherState)
	}
	if notInitialized {
		if otherState {
			return 0, fmt.Errorf("%w: %w: datastore is not an explicitly initialized 1API store while other 1API state exists",
				ErrStoreNotInitialized, ErrStoreStateWithoutDatastore)
		}
		return 0, fmt.Errorf("%w: datastore is not an explicitly initialized 1API store", ErrStoreNotInitialized)
	}
	if checkWAL {
		if err := validateWALFile(resolvedPath+"-wal", pageSize, otherState); err != nil {
			return 0, err
		}
	}
	// Re-check that the validated path still refers to the same open file
	// (no target swap / handle-file mismatch during pre-open validation).
	if err := verifyOpenFileMatchesPath(f, resolvedPath, size); err != nil {
		return 0, err
	}
	return pageSize, nil
}

// verifyOpenFileMatchesPath re-opens path with no-follow semantics and checks
// that it still refers to the same regular file and size as the already-open
// validated handle f. It fails closed with a static typed error if the path
// disappeared, became a symlink/reparse point, changed size, or now resolves
// to a different file (for example a hard-link/rename swap). It is a TOCTOU
// detection check within the documented threat-model boundary, not a defense
// against a fully compromised local host.
func verifyOpenFileMatchesPath(f *os.File, path string, expectedSize int64) error {
	handleInfo, err := f.Stat()
	if err != nil {
		return fmt.Errorf("%w: re-stat validated file", ErrStoreIO)
	}
	if !handleInfo.Mode().IsRegular() {
		return fmt.Errorf("%w: validated file is not a regular file", ErrStoreIO)
	}
	if handleInfo.Size() != expectedSize {
		return fmt.Errorf("%w: validated file changed size during validation", ErrStoreIO)
	}
	g, err := openReadOnlyFileNoFollow(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: validated file disappeared during validation", ErrStoreIO)
		}
		if errors.Is(err, ErrInvalidConfig) {
			return fmt.Errorf("%w: refusing symlink/reparse-point path", ErrInvalidConfig)
		}
		return err
	}
	defer func() { _ = g.Close() }()
	pathInfo, err := g.Stat()
	if err != nil {
		return fmt.Errorf("%w: stat reopened validated file", ErrStoreIO)
	}
	if !pathInfo.Mode().IsRegular() || !os.SameFile(handleInfo, pathInfo) {
		return fmt.Errorf("%w: validated file path changed during validation", ErrStoreIO)
	}
	if pathInfo.Size() != expectedSize {
		return fmt.Errorf("%w: validated file changed size during validation", ErrStoreIO)
	}
	return nil
}

const sizeMismatch = "datastore size metadata does not match file size (truncated or corrupt)"

// parseSQLiteHeader validates the 100-byte SQLite database header and the
// main database file size. It returns detail != "" for corrupt/truncated
// structural content, or notInitialized == true when the file is structurally
// valid SQLite but lacks the explicit store.Init application-id marker.
func parseSQLiteHeader(header []byte, fileSize int64) (pageSize int, notInitialized bool, detail string) {
	if len(header) < sqliteHeaderSize {
		return 0, false, "datastore header is truncated"
	}
	if string(header[:16]) != sqliteHeaderMagic {
		return 0, false, "datastore header magic is invalid"
	}
	rawPageSize := int(binary.BigEndian.Uint16(header[16:18]))
	if rawPageSize == 1 {
		pageSize = maxSQLitePageSize
	} else {
		pageSize = rawPageSize
	}
	if pageSize < minSQLitePageSize || pageSize > maxSQLitePageSize || pageSize&(pageSize-1) != 0 {
		return 0, false, "datastore page size is invalid"
	}
	// SQLite file-format read/write versions are 1 (legacy/rollback) or 2
	// (WAL). 1Key stores are created in WAL mode, but a valid SQLite snapshot
	// (for example VACUUM INTO output) can carry version 1; Open verifies the
	// effective WAL baseline pragma after opening.
	if header[18] < 1 || header[18] > 2 || header[19] < 1 || header[19] > 2 {
		return 0, false, "datastore file format version is invalid"
	}
	reserved := int(header[20])
	if pageSize-reserved < 480 {
		return 0, false, "datastore reserved page space is invalid"
	}
	if header[21] != 64 || header[22] != 32 || header[23] != 32 {
		return 0, false, "datastore payload fractions are invalid"
	}
	if schemaFormat := binary.BigEndian.Uint32(header[44:48]); schemaFormat > 4 {
		return 0, false, "datastore schema format is invalid"
	}
	if enc := binary.BigEndian.Uint32(header[56:60]); enc < 1 || enc > 3 {
		return 0, false, "datastore text encoding is invalid"
	}
	for _, b := range header[72:92] {
		if b != 0 {
			return 0, false, "datastore reserved header bytes are non-zero"
		}
	}
	if fileSize <= 0 || fileSize%int64(pageSize) != 0 {
		return 0, false, "datastore file is truncated or not page-aligned"
	}
	filePages := fileSize / int64(pageSize)
	if filePages <= 0 || filePages > int64(maxSQLitePageNo) {
		return 0, false, "datastore page count is invalid"
	}
	changeCounter := binary.BigEndian.Uint32(header[24:28])
	versionValidFor := binary.BigEndian.Uint32(header[92:96])
	inHeaderPages := binary.BigEndian.Uint32(header[28:32])
	if changeCounter == versionValidFor && inHeaderPages != 0 && int64(inHeaderPages) != filePages {
		return pageSize, false, sizeMismatch
	}
	if binary.BigEndian.Uint32(header[68:72]) != storeApplicationID {
		return pageSize, true, ""
	}
	return pageSize, false, ""
}

// walChecksum implements the SQLite WAL checksum algorithm over 8-byte blocks.
type walChecksum struct {
	s0, s1    uint32
	bigEndian bool
}

func (c *walChecksum) update(b []byte) {
	for len(b) >= 8 {
		var x0, x1 uint32
		if c.bigEndian {
			x0 = binary.BigEndian.Uint32(b[0:4])
			x1 = binary.BigEndian.Uint32(b[4:8])
		} else {
			x0 = binary.LittleEndian.Uint32(b[0:4])
			x1 = binary.LittleEndian.Uint32(b[4:8])
		}
		c.s0 += x0 + c.s1
		c.s1 += x1 + c.s0
		b = b[8:]
	}
}

// validateWALFile structurally validates a WAL file before SQLite opens the
// database, so SQLite cannot silently discard a corrupt/truncated WAL.
//
// A valid WAL has a valid 32-byte header (magic, version, page size matching
// the main DB, header checksum), a whole number of frames, and at least one
// active frame whose salt and cumulative checksum match the header.
//
// Exact trailing stale-generation rule (fail closed):
//   - Active frames are those whose salt matches the current WAL header; every
//     active frame's cumulative checksum must validate.
//   - A trailing stale tail from a prior WAL generation (after a checkpoint/
//     WAL reset) is tolerated ONLY when ALL of the following hold:
//     1. The active chain contains at least one frame and its last active
//     frame is a commit frame (non-zero database size). A salt+checksum
//     mismatch transition after a non-commit active frame is refused.
//     2. There are at least TWO trailing stale frames. A single unverifiable
//     trailing frame is refused (its checksum cannot be seeded without the
//     old WAL header, so accepting it could drop a corrupted active commit
//     frame).
//     3. Every stale frame has a valid non-zero page number and the same
//     stale salt pair, which differs from the current header salt.
//     4. Every stale frame after the first validates its cumulative checksum
//     chain seeded from the immediately preceding stale frame's stored
//     checksum (which itself is seeded from the first stale frame's stored
//     checksum).
//     The leading stale frame's own checksum cannot be verified without the
//     overwritten old header; this is an inherent leading-stale-frame
//     verification limit documented in docs/STORE.md. The >=2-stale-frame rule
//     is a deliberate fail-closed trade-off: a legitimate WAL reset that leaves
//     exactly one stale trailing frame is refused rather than risking silent
//     loss of a tampered active commit frame.
//
// Active-frame checksum/salt corruption, any ambiguous salt+checksum mismatch
// after a non-commit active frame, single/unverifiable stale tails, frame
// misalignment/torn frames, zero-length WAL and header corruption all fail
// closed with ErrStoreCorrupt. SQLite is never allowed to open and silently
// discard such a WAL.
func validateWALFile(walPath string, dbPageSize int, otherState bool) error {
	return validateWALFileHook(walPath, dbPageSize, otherState, nil)
}

// validateWALFileHook is validateWALFile with an optional test seam invoked
// immediately after the no-follow WAL handle is opened and before its handle
// metadata/content are validated. Production callers pass nil; tests use it to
// deterministically simulate a path swap or TOCTOU mutation during validation.
func validateWALFileHook(walPath string, dbPageSize int, otherState bool, afterOpen func(string)) error {
	// Open a read-only no-follow handle rather than Lstat+Open, so a symlink/
	// reparse swap cannot redirect validation and the size/type checks come
	// from the opened handle (fstat). A missing WAL is the only benign case.
	f, err := openReadOnlyFileNoFollow(walPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer func() { _ = f.Close() }()
	if afterOpen != nil {
		afterOpen(walPath)
	}
	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("%w: stat WAL file", ErrStoreIO)
	}
	if !fi.Mode().IsRegular() {
		return datastoreInvalidError("WAL path is not a regular file", otherState)
	}
	size := fi.Size()
	if size == 0 {
		return datastoreInvalidError("WAL file is zero-length", otherState)
	}
	if size < walHeaderSize {
		return datastoreInvalidError("WAL file is truncated (incomplete header)", otherState)
	}
	if size == walHeaderSize {
		return datastoreInvalidError("WAL file is truncated (no frames)", otherState)
	}
	r := bufio.NewReaderSize(f, 64*1024)

	header := make([]byte, walHeaderSize)
	if _, err := io.ReadFull(r, header); err != nil {
		return datastoreInvalidError("WAL header is truncated or unreadable", otherState)
	}
	magic := binary.BigEndian.Uint32(header[0:4])
	var bigEndian bool
	switch magic {
	case walMagicLE:
		bigEndian = false
	case walMagicBE:
		bigEndian = true
	default:
		return datastoreInvalidError("WAL header magic is invalid", otherState)
	}
	if version := binary.BigEndian.Uint32(header[4:8]); version != walFormatVersion {
		return datastoreInvalidError("WAL format version is invalid", otherState)
	}
	walPageSize := int(binary.BigEndian.Uint32(header[8:12]))
	if walPageSize < minSQLitePageSize || walPageSize > maxSQLitePageSize || walPageSize&(walPageSize-1) != 0 {
		return datastoreInvalidError("WAL page size is invalid", otherState)
	}
	if walPageSize != dbPageSize {
		return datastoreInvalidError("WAL page size does not match datastore page size", otherState)
	}
	salt1 := binary.BigEndian.Uint32(header[16:20])
	salt2 := binary.BigEndian.Uint32(header[20:24])
	storedS0 := binary.BigEndian.Uint32(header[24:28])
	storedS1 := binary.BigEndian.Uint32(header[28:32])
	headerCksum := walChecksum{bigEndian: bigEndian}
	headerCksum.update(header[:24])
	if headerCksum.s0 != storedS0 || headerCksum.s1 != storedS1 {
		return datastoreInvalidError("WAL header checksum mismatch", otherState)
	}

	frameSize := int64(walFrameHeaderSize + walPageSize)
	payloadBytes := size - walHeaderSize
	if payloadBytes <= 0 || payloadBytes%frameSize != 0 {
		return datastoreInvalidError("WAL file is truncated mid-frame", otherState)
	}
	nFrames := payloadBytes / frameSize
	if nFrames == 0 {
		return datastoreInvalidError("WAL file is truncated (no frames)", otherState)
	}

	frameHeader := make([]byte, walFrameHeaderSize)
	pageBuf := make([]byte, walPageSize)
	current := headerCksum
	activeFrames := int64(0)
	lastActiveWasCommit := false
	staleFrames := int64(0)
	staleStarted := false
	var staleSalt1, staleSalt2 uint32

	for frameIdx := int64(0); frameIdx < nFrames; frameIdx++ {
		if _, err := io.ReadFull(r, frameHeader); err != nil {
			return datastoreInvalidError("WAL frame header is truncated or unreadable", otherState)
		}
		if _, err := io.ReadFull(r, pageBuf); err != nil {
			return datastoreInvalidError("WAL frame data is truncated or unreadable", otherState)
		}
		pgno := binary.BigEndian.Uint32(frameHeader[0:4])
		dbSize := binary.BigEndian.Uint32(frameHeader[4:8])
		frameSalt1 := binary.BigEndian.Uint32(frameHeader[8:12])
		frameSalt2 := binary.BigEndian.Uint32(frameHeader[12:16])
		storedFrameS0 := binary.BigEndian.Uint32(frameHeader[16:20])
		storedFrameS1 := binary.BigEndian.Uint32(frameHeader[20:24])
		saltOK := frameSalt1 == salt1 && frameSalt2 == salt2

		if !staleStarted {
			expected := current
			expected.update(frameHeader[:8])
			expected.update(pageBuf)
			cksumOK := expected.s0 == storedFrameS0 && expected.s1 == storedFrameS1
			switch {
			case saltOK && cksumOK:
				if pgno == 0 || pgno > maxSQLitePageNo {
					return datastoreInvalidError("WAL frame has an invalid page number", otherState)
				}
				if dbSize > maxSQLitePageNo {
					return datastoreInvalidError("WAL commit frame has an invalid database size", otherState)
				}
				current = expected
				activeFrames++
				lastActiveWasCommit = dbSize != 0
				continue
			case saltOK && !cksumOK:
				return datastoreInvalidError("WAL frame checksum mismatch", otherState)
			case !saltOK && cksumOK:
				return datastoreInvalidError("WAL frame salt does not match WAL header", otherState)
			default:
				// Candidate trailing stale frames from a prior WAL generation
				// after a checkpoint/WAL reset. It is only accepted if the
				// active chain ended on a commit and the stale tail has at
				// least two frames (verified below after scanning).
				if !lastActiveWasCommit {
					return datastoreInvalidError("WAL trailing frame is not a verifiable stale-generation tail after a non-commit active frame", otherState)
				}
				if pgno == 0 || pgno > maxSQLitePageNo {
					return datastoreInvalidError("WAL stale frame has an invalid page number", otherState)
				}
				staleStarted = true
				staleFrames = 1
				staleSalt1, staleSalt2 = frameSalt1, frameSalt2
				current = walChecksum{s0: storedFrameS0, s1: storedFrameS1, bigEndian: bigEndian}
				continue
			}
		}

		// Continuing the stale tail: same old salt, coherent checksum chain,
		// valid page number.
		if frameSalt1 != staleSalt1 || frameSalt2 != staleSalt2 {
			return datastoreInvalidError("WAL stale tail salt mismatch", otherState)
		}
		if pgno == 0 || pgno > maxSQLitePageNo {
			return datastoreInvalidError("WAL stale frame has an invalid page number", otherState)
		}
		expected := current
		expected.update(frameHeader[:8])
		expected.update(pageBuf)
		if expected.s0 != storedFrameS0 || expected.s1 != storedFrameS1 {
			return datastoreInvalidError("WAL stale tail checksum mismatch", otherState)
		}
		current = expected
		staleFrames++
	}
	if activeFrames == 0 {
		return datastoreInvalidError("WAL file contains no active frames", otherState)
	}
	if staleStarted && staleFrames < 2 {
		return datastoreInvalidError("WAL trailing stale-generation tail cannot be verified (fewer than two stale frames)", otherState)
	}
	// Re-check that the WAL path still refers to the same open handle (no
	// symlink/reparse or target swap during validation).
	if err := verifyOpenFileMatchesPath(f, walPath, size); err != nil {
		return err
	}
	return nil
}
