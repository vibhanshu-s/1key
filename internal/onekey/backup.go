package onekey

// Backup, restore and changing the passphrase.
//
// A backup is one file holding a copy of the encrypted datastore and its key
// items, encrypted once more so it does not show names or websites. It opens
// with the passphrase 1Key had when it was made.

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"time"

	"1api.local/core/internal/audit"
	"1api.local/core/internal/keyprovider"
	"1api.local/core/internal/redaction"
)

const (
	backupFormat   = "1key-backup-1"
	BackupExt      = ".1keybackup"
	maxBackupFile  = 128 << 20
	maxBackupPlain = 1 << 30
	passChangeFile = "passphrase-change.json"
	kekItemFile    = "vault-kek-v1.json"
	rootItemFile   = "audit-root.v1.json"
)

var (
	ErrNotBackup      = errors.New("this is not a 1Key backup file")
	ErrBackupLocked   = errors.New("this passphrase does not open the backup. Use the one 1Key had when the backup was made. If you are sure it is right, the file is damaged")
	ErrBackupTooBig   = errors.New("1Key's data is too large for a backup file")
	ErrBackupWrite    = errors.New("the backup could not be saved. Check that the folder can be written to and the disk is not full")
	ErrBackupInvalid  = errors.New("the backup opened, but its contents are not usable. Nothing was restored")
	ErrBackupUnusable = errors.New("1Key tried the new backup out and it did not open, so it was not kept. Part of what is saved here is damaged. Your older backups are not touched; until you have a working one, keep the passwords and keys somewhere else too")
	ErrSamePass       = errors.New("the new passphrase is the same as the old one")

	ErrPassphraseSet = errors.New("your passphrase was changed, but 1Key could not open again by itself. Open it with the new passphrase")
)

// backupContents is one line of JSON, followed by the datastore itself. The
// datastore is only ever streamed: it can be much larger than the rest.
type backupContents struct {
	Created time.Time `json:"created"`
	KEK     []byte    `json:"kek"`
	Root    []byte    `json:"root"`
	DBSize  int64     `json:"db_size"`
}

var readBack = os.ReadFile // tests make it fail

// Backup writes a new backup file into folder and returns its path. pass must
// be the current passphrase. Before it reports success, the file is read back
// and restored in full next to the real data. logOK tells whether the
// activity log in it passed its check; the saved items are fine either way.
func (s *Service) Backup(ctx context.Context, folder string, pass []byte) (path string, logOK bool, err error) {
	defer s.idle.begin()()
	defer debug.FreeOSMemory()
	if err := s.VerifyPassphrase(ctx, pass); err != nil {
		return "", false, err
	}
	data, err := s.packBackup(ctx, pass)
	if err != nil {
		return "", false, err
	}
	if len(data) > maxBackupFile {
		return "", false, ErrBackupTooBig
	}
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return "", false, ErrBackupWrite
	}
	path, err = writeNewFile(filepath.Join(folder, "1Key "+s.now().Format("2006-01-02 15.04")), BackupExt, data)
	if err != nil {
		return "", false, ErrBackupWrite
	}
	data = nil
	got, err := readBack(path)
	if err == nil {
		tmp := filepath.Join(s.dir, DBFileName+"-trial-"+RandomToken()[:12])
		if err = os.Mkdir(tmp, 0o700); err == nil {
			_, logOK, err = unpackTo(ctx, tmp, got, pass)
			_ = os.RemoveAll(tmp)
		}
	}
	if err != nil {
		_ = os.Remove(path)
		if errors.Is(err, ErrBackupInvalid) {
			return "", false, ErrBackupUnusable
		}
		return "", false, ErrBackupWrite
	}
	s.AuditEvent(ctx, "onekey.backup_made", map[string]any{"file": filepath.Base(path)})
	return path, logOK, nil
}

// packBackup holds the service lock so the datastore and key items match.
func (s *Service) packBackup(ctx context.Context, pass []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.requireUnlocked(); err != nil {
		return nil, err
	}
	c := backupContents{Created: s.now().UTC()}
	snap := filepath.Join(s.dir, DBFileName+"-backup-"+RandomToken()[:12])
	defer os.Remove(snap)
	if err := s.st.Snapshot(ctx, snap); err != nil {
		return nil, ErrInternal
	}
	for f, to := range map[string]*[]byte{kekItemFile: &c.KEK, rootItemFile: &c.Root} {
		b, err := os.ReadFile(filepath.Join(s.dir, "keys", f))
		if err != nil {
			return nil, ErrInternal
		}
		*to = b
	}
	db, err := os.Open(snap)
	if err != nil {
		return nil, ErrInternal
	}
	defer db.Close()
	st, err := db.Stat()
	if err != nil {
		return nil, ErrInternal
	}
	if c.DBSize = st.Size(); c.DBSize > maxBackupPlain {
		return nil, ErrBackupTooBig
	}
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	if err := json.NewEncoder(w).Encode(c); err != nil {
		return nil, ErrInternal
	}
	if _, err := io.Copy(w, db); err != nil {
		return nil, ErrInternal
	}
	if err := w.Close(); err != nil {
		return nil, ErrInternal
	}
	out, err := keyprovider.SealWithPassphrase(pass, backupFormat, z.Bytes())
	if err != nil {
		return nil, ErrInternal
	}
	return out, nil
}

// unpackBackup opens a backup and gives its datastore to useDB, whose error
// it returns. Whatever useDB leaves is read too, so the file is checked whole.
func unpackBackup(data, pass []byte, useDB func(io.Reader) error) (backupContents, error) {
	var c backupContents
	z, err := keyprovider.OpenWithPassphrase(pass, backupFormat, data)
	if errors.Is(err, keyprovider.ErrInvalidInput) {
		return c, ErrNotBackup
	} else if err != nil {
		return c, ErrBackupLocked
	}
	r, err := gzip.NewReader(bytes.NewReader(z))
	if err != nil {
		return c, ErrBackupInvalid
	}
	br := bufio.NewReaderSize(r, 64<<10)
	line, err := br.ReadSlice('\n') // fails if longer than the buffer
	if err != nil {
		return c, ErrBackupInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if dec.Decode(&c) != nil || len(c.KEK) == 0 || len(c.Root) == 0 || c.DBSize <= 0 || c.DBSize > maxBackupPlain {
		return c, ErrBackupInvalid
	}
	db := &io.LimitedReader{R: br, N: c.DBSize}
	if err := useDB(db); err != nil {
		return c, err
	}
	if _, err := io.Copy(io.Discard, db); err != nil || db.N != 0 {
		return c, ErrBackupInvalid
	}
	if _, err := br.ReadByte(); err != io.EOF { // also checks gzip's own sum
		return c, ErrBackupInvalid
	}
	return c, nil
}

// writeNewFile never replaces a file: it adds a number until the name is new.
func writeNewFile(base, ext string, data []byte) (string, error) {
	for i := 1; i < 1000; i++ {
		path := base + ext
		if i > 1 {
			path = base + " (" + strconv.Itoa(i) + ")" + ext
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		_, err = f.Write(data)
		if err == nil {
			err = f.Sync()
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(path)
			return "", err
		}
		return path, nil
	}
	return "", ErrBackupWrite
}

// Restore puts a backup into dir and returns it unlocked. Everything is tried
// out in a folder of its own first; if anything is wrong, dir stays as it was.
// Whatever dir held is set aside, never deleted; a 1Key that can be opened is
// only replaced with opts.Replace.
func Restore(ctx context.Context, dir string, data, pass []byte, opts Options) (*Service, error) {
	defer debug.FreeOSMemory()
	if foreignDataDir(dir) {
		return nil, ErrForeignDataDir
	}
	if IsInitialized(dir) && !opts.Replace {
		return nil, ErrAlreadyInitialized
	}
	// Checked whole before anything is written.
	if _, err := unpackBackup(data, pass, func(io.Reader) error { return nil }); err != nil {
		return nil, err
	}
	var c backupContents
	var logOK bool
	if err := install(dir, opts, func(tmp string) (err error) {
		c, logOK, err = unpackTo(ctx, tmp, data, pass)
		return err
	}); err != nil {
		return nil, err
	}
	s, err := Open(ctx, dir, opts)
	if err != nil {
		return nil, err
	}
	if err := s.Unlock(ctx, pass); err != nil {
		_ = s.Close()
		return nil, err
	}
	s.restoredFrom, s.logAltered = c.Created, !logOK
	details := map[string]any{"made": c.Created.Format(time.RFC3339)}
	if !logOK {
		details["log"] = "altered"
	}
	s.AuditEvent(ctx, "onekey.restored", details)
	return s, nil
}

// unpackTo writes a backup into the empty folder dir and proves that it opens.
// An altered activity log does not keep the owner from the saved items, which
// are protected on their own; it is reported.
func unpackTo(ctx context.Context, dir string, data, pass []byte) (c backupContents, logOK bool, err error) {
	keys := filepath.Join(dir, "keys")
	if err := os.Mkdir(keys, 0o700); err != nil {
		return c, false, err
	}
	for _, d := range []string{dir, keys} {
		if err := hardenDataPath(d, true); err != nil {
			return c, false, dataDirPermissionError(d, err)
		}
	}
	if c, err = unpackBackup(data, pass, func(db io.Reader) error { return writeSecureFrom(filepath.Join(dir, DBFileName), db, 0o600) }); err != nil {
		return c, false, err
	}
	for f, item := range map[string][]byte{kekItemFile: c.KEK, rootItemFile: c.Root} {
		if err := writeSecureFile(filepath.Join(keys, f), item, 0o600); err != nil {
			return c, false, err
		}
	}
	s, err := Open(ctx, dir, Options{})
	if err != nil {
		return c, false, ErrBackupInvalid
	}
	s.trial = true
	if err := s.Unlock(ctx, pass); err != nil {
		_ = s.Close()
		return c, false, ErrBackupInvalid
	}
	_, logErr := s.VerifyAudit(ctx)
	if err := s.Close(); err != nil {
		return c, false, ErrBackupInvalid
	}
	return c, logErr == nil, nil
}

// LogAltered reports that the restored activity log did not pass its check.
func (s *Service) LogAltered() bool { return s.logAltered }

// RestoredFrom is when the backup this 1Key was just restored from was made.
func (s *Service) RestoredFrom() time.Time { return s.restoredFrom }

// ---- changing the passphrase ----

// passChange holds both key items for the new passphrase. Writing this one
// file is the moment the change happens: if 1Key stops before that the old
// passphrase still works, and after it the change is completed at next start.
type passChange struct {
	KEK  []byte `json:"kek"`
	Root []byte `json:"root"`
}

// finishPassphraseChange completes a change that was decided but not finished.
func finishPassphraseChange(dir string) error {
	path := filepath.Join(dir, passChangeFile)
	var b []byte
	err := patiently(func() (err error) { b, err = os.ReadFile(path); return err })
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var c passChange
	if err != nil || json.Unmarshal(b, &c) != nil || !keyprovider.IsPassphraseItem(c.KEK) || !audit.IsRootItem(c.Root) {
		if err == nil { // rubbish: the key items are perhaps old, so do not guess
			return ErrDamaged
		}
		return errors.New("1Key could not finish changing your passphrase: " + path + " cannot be read. Nothing was deleted")
	}
	keys := filepath.Join(dir, "keys")
	for f, data := range map[string][]byte{kekItemFile: c.KEK, rootItemFile: c.Root} {
		if err := writeSecureFile(filepath.Join(keys, f), data, 0o600); err != nil {
			return err
		}
	}
	if err := patiently(func() error { return os.Remove(path) }); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("1Key could not finish changing your passphrase; start it again")
	}
	return nil
}

// ChangePassphrase replaces old with next, ends every agent's access and
// leaves 1Key unlocked. Backups made earlier keep the old passphrase.
// ErrPassphraseSet means the change is made but 1Key is still locked.
func (s *Service) ChangePassphrase(ctx context.Context, old, next []byte) error {
	defer debug.FreeOSMemory()
	if err := checkNewPassphrase(next); err != nil {
		return err
	}
	if bytes.Equal(old, next) {
		return ErrSamePass
	}
	v, err := s.kekVersion(ctx)
	if err != nil {
		return err
	}
	if v != 1 { // 1Key only ever makes version 1
		return ErrInternal
	}
	if err := s.preparePassphrase(ctx, v, old, next); err != nil {
		return err
	}
	// The backup codes hold the old passphrase. They open nothing any more.
	_ = patiently(func() error { return os.Remove(filepath.Join(s.dir, recoveryFile)) })
	s.AuditEvent(ctx, "onekey.passphrase_changed", map[string]any{})
	s.Lock()
	if err := s.Unlock(ctx, next); err != nil {
		return ErrPassphraseSet
	}
	return nil
}

func (s *Service) preparePassphrase(ctx context.Context, v uint32, old, next []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.requireUnlocked(); err != nil {
		return err
	}
	kp, err := keyprovider.NewPassphraseProvider(keyprovider.ProviderOptions{Kind: keyprovider.KindPassphrase, DataDir: s.dir, UnlockMaterial: old})
	if err != nil {
		return ErrWrongPassphrase
	}
	defer kp.Close()
	if _, err := kp.Unlock(ctx, v); err != nil {
		return ErrWrongPassphrase
	}
	root, err := audit.NewPassphraseRootProvider(s.dir, old)
	if err != nil {
		return ErrWrongPassphrase
	}
	defer root.Close()
	var c passChange
	if c.KEK, err = kp.RewrapItem(ctx, v, next); err != nil {
		return ErrInternal
	}
	if c.Root, err = root.RewrapRootItem(ctx, next); err != nil {
		return ErrInternal
	}
	b, err := json.Marshal(c)
	if err != nil {
		return ErrInternal
	}
	defer redaction.Wipe(b)
	return writeDataFileAtomic(filepath.Join(s.dir, passChangeFile), b, 0o600)
}
