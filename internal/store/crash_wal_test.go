package store

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// crashSnapshot is what a killed program leaves: the files as they are while
// the store is open. commits[i] is the WAL size once i+1 rows are committed.
type crashSnapshot struct {
	db, wal, manifest []byte
	commits           []int64
	before            int // rows that are already in the main file
}

func takeCrashSnapshot(t *testing.T, reset bool) crashSnapshot {
	t.Helper()
	ctx := context.Background()
	path := faultSeedClosedDatabase(t, t.TempDir(), "a.db")
	var c crashSnapshot
	c.before = 20
	c.manifest, _ = os.ReadFile(integrityManifestPath(path))
	if len(c.manifest) == 0 {
		t.Fatal("no manifest after a clean close")
	}
	s, err := Open(ctx, Config{Path: path, BusyTimeout: time.Second, RecoverCrash: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	add := func(id int) {
		if err := s.WriteTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "INSERT INTO fault_ledger(id, value) VALUES (?, ?)", id, strings.Repeat("x", 9000))
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	if reset { // the WAL starts again over its old contents
		for i := 0; i < 5; i++ {
			add(21 + i)
		}
		c.before = 25
		if _, err := s.db.Exec("PRAGMA wal_checkpoint(PASSIVE)"); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 3; i++ {
		add(c.before + 1 + i)
		b, err := os.ReadFile(path + "-wal")
		if err != nil {
			t.Fatal(err)
		}
		c.wal = b
		c.commits = append(c.commits, activeCommitEnd(t, b))
	}
	if c.db, err = os.ReadFile(path); err != nil {
		t.Fatal(err)
	}
	return c
}

func activeCommitEnd(t *testing.T, wal []byte) (end int64) {
	t.Helper()
	page := int(binary.BigEndian.Uint32(wal[8:]))
	for at := walHeaderSize; at+walFrameHeaderSize+page <= len(wal); at += walFrameHeaderSize + page {
		if string(wal[at+8:at+16]) != string(wal[16:24]) {
			break
		}
		if binary.BigEndian.Uint32(wal[at+4:]) != 0 {
			end = int64(at + walFrameHeaderSize + page)
		}
	}
	return end
}

// openCrashed returns the number of rows, or the error of Open.
func openCrashed(t *testing.T, db, wal, manifest []byte, recover bool) (int, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "a.db")
	for f, b := range map[string][]byte{path: db, path + "-wal": wal, integrityManifestPath(path): manifest} {
		if b != nil {
			if err := os.WriteFile(f, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	s, err := Open(context.Background(), Config{Path: path, BusyTimeout: time.Second, RecoverCrash: recover})
	if err != nil {
		return 0, err
	}
	n := 0
	if err := s.db.QueryRow("SELECT count(*) FROM fault_ledger").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// And after a clean close it opens the ordinary, strict way.
	s, err = Open(context.Background(), Config{Path: path, BusyTimeout: time.Second})
	if err != nil {
		t.Fatalf("not usable after recovery: %v", err)
	}
	_ = s.Close()
	return n, nil
}

// Wherever a program is stopped while it writes, every committed row is there
// afterwards, with and without an old generation behind the end of the WAL.
func TestRecoverCrashKeepsEveryCommit(t *testing.T) {
	for name, reset := range map[string]bool{"new WAL": false, "restarted WAL": true} {
		t.Run(name, func(t *testing.T) {
			c := takeCrashSnapshot(t, reset)
			last := c.commits[len(c.commits)-1]
			if reset && int64(len(c.wal)) <= last {
				t.Fatal("the WAL holds no old generation: the test proves nothing")
			}
			cuts := []int64{0, 1, 31, 32, 33, 56, 57, 3000}
			for _, e := range c.commits {
				cuts = append(cuts, e-4097, e-4096, e-1, e, e+1, e+24, e+25)
			}
			for _, cut := range cuts {
				if cut > int64(len(c.wal)) {
					continue
				}
				want := c.before
				for _, e := range c.commits {
					if cut >= e {
						want++
					}
				}
				if got, err := openCrashed(t, c.db, c.wal[:cut], nil, true); err != nil || got != want {
					t.Errorf("cut at %d: %d rows (%v), want %d", cut, got, err, want)
				}
			}
		})
	}
}

func TestRecoverCrashManifest(t *testing.T) {
	c := takeCrashSnapshot(t, true)
	// Killed right after the WAL was restarted: the main file is newer than the
	// manifest from the last clean close.
	page := int64(binary.BigEndian.Uint32(c.wal[8:]))
	torn := append([]byte(nil), c.wal...)
	torn[walHeaderSize+walFrameHeaderSize+page-1] ^= 1 // the page of the first frame was not written yet
	for at := int64(walHeaderSize) + walFrameHeaderSize + page; at+16 <= int64(len(torn)); at += walFrameHeaderSize + page {
		copy(torn[at+8:], "OLDSALTS")
	}
	if got, err := openCrashed(t, c.db, torn, c.manifest, true); err != nil || got != c.before {
		t.Errorf("%d rows (%v), want %d", got, err, c.before)
	}
	// While open there is no manifest that a crash could make wrong.
	path := faultSeedClosedDatabase(t, t.TempDir(), "b.db")
	s, err := Open(context.Background(), Config{Path: path, RecoverCrash: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(integrityManifestPath(path)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the manifest is still there while the store is open: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(integrityManifestPath(path)); err != nil {
		t.Errorf("no manifest after a clean close: %v", err)
	}
}

// Killed while the WAL is copied into the main file: the header says more
// pages than the file has.
func TestRecoverCrashDuringCheckpoint(t *testing.T) {
	c := takeCrashSnapshot(t, false)
	page := int64(binary.BigEndian.Uint32(c.wal[8:]))
	db := append([]byte(nil), c.db...)
	copied := false
	for at := int64(walHeaderSize); at < c.commits[2]; at += walFrameHeaderSize + page {
		if binary.BigEndian.Uint32(c.wal[at:]) == 1 {
			copy(db[:page], c.wal[at+walFrameHeaderSize:])
			copied = true
		}
	}
	if !copied || int64(binary.BigEndian.Uint32(db[28:]))*page == int64(len(db)) {
		t.Fatal("the main file still has the right size: the test proves nothing")
	}
	if got, err := openCrashed(t, db, c.wal, nil, true); err != nil || got != c.before+3 {
		t.Errorf("%d rows (%v), want %d", got, err, c.before+3)
	}
	if _, err := openCrashed(t, db, nil, nil, true); !errors.Is(err, ErrStoreCorrupt) {
		t.Errorf("a cut main file without its WAL was accepted: %v", err)
	}
}

// Damage that no crash causes is still refused, and without RecoverCrash
// everything is.
func TestRecoverCrashRefusesDamage(t *testing.T) {
	c := takeCrashSnapshot(t, false)
	change := func(at int64) []byte { b := append([]byte(nil), c.wal...); b[at] ^= 0xff; return b }
	for name, wal := range map[string][]byte{"magic": change(0), "page size": change(9), "header checksum": change(25), "first commit": change(100), "second commit": change(c.commits[0] + 100)} {
		if n, err := openCrashed(t, c.db, wal, nil, true); !errors.Is(err, ErrStoreCorrupt) {
			t.Errorf("%s: opened with %d rows (%v)", name, n, err)
		}
	}
	// A salt that is wrong is damage, wherever it is.
	page := int64(binary.BigEndian.Uint32(c.wal[8:]))
	for at := int64(walHeaderSize); at < c.commits[2]; at += walFrameHeaderSize + page {
		for i := int64(8); i < 16; i++ {
			wal := append([]byte(nil), c.wal...)
			wal[at+i] ^= 1
			if n, err := openCrashed(t, c.db, wal, nil, true); !errors.Is(err, ErrStoreCorrupt) {
				t.Errorf("salt of the frame at %d: opened with %d rows (%v)", at, n, err)
			}
		}
	}
	for name, wal := range map[string][]byte{"empty": {}, "cut": c.wal[:c.commits[2]-1]} {
		if _, err := openCrashed(t, c.db, wal, nil, false); !errors.Is(err, ErrStoreCorrupt) {
			t.Errorf("%s: accepted without RecoverCrash: %v", name, err)
		}
	}
}

// A damaged manifest is not a damaged datastore; a damaged datastore is.
func TestRecoverCrashDamagedManifest(t *testing.T) {
	path := faultSeedClosedDatabase(t, t.TempDir(), "a.db")
	db, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	man, err := os.ReadFile(integrityManifestPath(path))
	if err != nil {
		t.Fatal(err)
	}
	for at := range man {
		b := append([]byte(nil), man...)
		b[at] ^= 1 << (at % 8)
		if n, err := openCrashed(t, db, nil, b, true); err != nil || n != 20 {
			t.Errorf("bit in the manifest at %d: %d rows (%v)", at, n, err)
		}
	}
	for _, at := range []int{len(db) - 1, len(db) / 2, 5000} {
		b := append([]byte(nil), db...)
		b[at] ^= 1
		if _, err := openCrashed(t, b, nil, man, true); !errors.Is(err, ErrStoreIntegrityMismatch) {
			t.Errorf("bit in the datastore at %d: %v", at, err)
		}
	}
	bad := append([]byte(nil), man...)
	bad[len(bad)-10] ^= 1
	if _, err := openCrashed(t, db, nil, bad, false); !errors.Is(err, ErrStoreIntegrityMismatch) {
		t.Errorf("accepted without RecoverCrash: %v", err)
	}
}
