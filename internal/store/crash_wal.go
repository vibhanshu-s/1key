package store

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"os"
)

// repairCrashedWAL is used only with Config.RecoverCrash, under the process
// lock and before SQLite opens the datastore. A program that is killed, or a
// PC that loses power, leaves a WAL that validateWALFile refuses although
// nothing that was committed is missing: an empty file, or a transaction that
// was being written. This cuts off exactly that rest, which SQLite would
// ignore anyway. Anything that does not look like such a rest stays untouched
// and is refused as before.
func repairCrashedWAL(dbPath string, dbPageSize int) error {
	walPath := dbPath + "-wal"
	verr := validateWALFile(walPath, dbPageSize, false)
	if verr == nil || !errors.Is(verr, ErrStoreCorrupt) {
		return verr
	}
	f, err := openExistingFileNoFollow(walPath)
	if err != nil {
		return err
	}
	size, keep, err := committedWAL(f, dbPageSize)
	if err == nil && keep > 0 {
		if err = f.Truncate(keep); err == nil {
			err = f.Sync()
		}
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if errors.Is(err, errNotCrash) {
		return verr
	}
	if err != nil {
		return fmt.Errorf("%w: repair datastore WAL after a crash", ErrStoreIO)
	}
	if keep > 0 {
		return nil
	}
	// Nothing is committed in it. A WAL with contents was in use since the
	// last clean close, so the integrity manifest from then is out of date.
	if size > 0 {
		if err := removeIntegrityManifest(dbPath); err != nil {
			return err
		}
	}
	if err := os.Remove(walPath); err != nil {
		return fmt.Errorf("%w: remove empty datastore WAL", ErrStoreIO)
	}
	return nil
}

var errNotCrash = errors.New("not the rest of a crash")

// committedWAL returns how many bytes of the WAL hold committed transactions
// (0: none), or errNotCrash if the file is damaged in another way: a header
// that is wrong, or a bad frame with more than the one unfinished transaction
// behind it.
func committedWAL(f *os.File, dbPageSize int) (size, keep int64, err error) {
	fi, err := f.Stat()
	if err != nil {
		return 0, 0, err
	}
	size = fi.Size()
	if size < walHeaderSize { // the header is complete on disk before any commit
		return size, 0, nil
	}
	r := bufio.NewReaderSize(f, 64*1024)
	header := make([]byte, walHeaderSize)
	if _, err := io.ReadFull(r, header); err != nil {
		return size, 0, err
	}
	sum := walChecksum{}
	switch binary.BigEndian.Uint32(header) {
	case walMagicLE:
	case walMagicBE:
		sum.bigEndian = true
	default:
		return size, 0, errNotCrash
	}
	sum.update(header[:24])
	if sum.s0 != binary.BigEndian.Uint32(header[24:]) || sum.s1 != binary.BigEndian.Uint32(header[28:]) ||
		binary.BigEndian.Uint32(header[4:]) != walFormatVersion || int64(binary.BigEndian.Uint32(header[8:])) != int64(dbPageSize) {
		return size, 0, errNotCrash
	}
	frame := make([]byte, walFrameHeaderSize+dbPageSize)
	chain, ended := true, false // ended: the unfinished transaction's last frame was seen
	for at := int64(walHeaderSize); at+int64(len(frame)) <= size; at += int64(len(frame)) {
		if _, err := io.ReadFull(r, frame); err != nil {
			return size, 0, err
		}
		current := string(frame[8:16]) == string(header[16:24]) // the salts
		commit := binary.BigEndian.Uint32(frame[4:]) != 0
		if chain {
			sum.update(frame[:8])
			sum.update(frame[walFrameHeaderSize:])
			chain = current && sum.s0 == binary.BigEndian.Uint32(frame[16:]) && sum.s1 == binary.BigEndian.Uint32(frame[20:])
			if chain {
				if commit {
					keep = at + int64(len(frame))
				}
				continue
			}
		}
		if !current {
			// Restarting the WAL changes both salts. A frame with one of
			// them right belongs to this WAL and is damaged.
			if string(frame[8:12]) == string(header[16:20]) || string(frame[12:16]) == string(header[20:24]) {
				return size, 0, errNotCrash
			}
			continue // left from before the WAL was last restarted
		}
		if ended {
			return size, 0, errNotCrash
		}
		ended = commit
	}
	return size, keep, nil
}

// onlyManifestDamaged is used only with Config.RecoverCrash, when the integrity
// manifest does not fit the datastore. It reports whether the damage is in the
// manifest: it cannot be read, or its digest is nearly the one of the file. Any
// change of the datastore changes about half the bits of its digest.
func onlyManifestDamaged(ctx context.Context, dbPath string) bool {
	fi, err := os.Lstat(integrityManifestPath(dbPath))
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	old, present, err := readIntegrityManifestStrict(integrityManifestPath(dbPath))
	if err != nil {
		return errors.Is(err, ErrStoreIntegrityMismatch)
	}
	now, err := buildIntegrityManifestFromFile(ctx, dbPath)
	if !present || err != nil {
		return false
	}
	differ := 0
	for i := range now.Digest {
		differ += bits.OnesCount8(now.Digest[i] ^ old.Digest[i])
	}
	return differ <= 16
}

// removeIntegrityManifest removes a manifest that is about to be out of date.
func removeIntegrityManifest(dbPath string) error {
	if err := os.Remove(integrityManifestPath(dbPath)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: remove datastore integrity manifest", ErrStoreIO)
	}
	return nil
}
