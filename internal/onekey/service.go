// Package onekey is the 1Key application service: it owns the encrypted
// vault (internal/vault + passphrase KEK provider), the placeholder table, the
// signed audit log (internal/audit) and lock/unlock state, and it implements
// gateway.Resolver so the loopback proxy can swap a placeholder for a real key
// without ever importing the vault.
//
// Promises enforced here:
//   - real keys enter only through AddKey/RotateKey as []byte, are encrypted
//     immediately and are never returned by any method (no read path);
//   - placeholders are random (not derived from keys) and only their SHA-256
//     digest is stored;
//   - every mutation and every key use is audited in the same transaction.
package onekey

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"1api.local/core/internal/audit"
	"1api.local/core/internal/gateway"
	"1api.local/core/internal/keyprovider"
	"1api.local/core/internal/logx"
	"1api.local/core/internal/procpeer"
	"1api.local/core/internal/redaction"
	"1api.local/core/internal/store"
	"1api.local/core/internal/vault"
)

// DBFileName is the datastore file inside the data directory.
const DBFileName = "1key.db"

const (
	actorLocal   = "local-user"
	purposeOne   = "1key"
	minPassLen   = 8
	maxSecretLen = 8192
)

// Static, user-facing errors. Each says what to do next and never includes
// secret material, placeholders or raw OS text.
var (
	ErrNotInitialized     = errors.New("1Key is not set up yet. Run: 1key init")
	ErrDamaged            = errors.New("what 1Key saved on this computer is damaged and cannot be opened. " + sayDamaged)
	ErrInUse              = errors.New("another 1Key has your data open. Close it, or restart the computer, and start 1Key again")
	ErrAlreadyInitialized = errors.New("1Key is already set up in this data directory; nothing was changed. Use: 1key status")
	ErrLocked             = errors.New("1Key is locked. Run: 1key unlock")
	ErrWrongPassphrase    = errors.New("wrong passphrase. Try again (passphrases are case-sensitive)")
	ErrWeakPassphrase     = errors.New("passphrase is too short: use at least 8 characters")
	ErrCommonPassphrase   = errors.New("that passphrase is one of the first that guessing programs try. Choose another; a few random words work best")
	ErrKeyExists          = errors.New("something is already saved under that name. Pick another name, or edit what is saved")
	ErrKeyNotFound        = errors.New("no key with that name. See your keys with: 1key list")
	ErrKeyRevoked         = errors.New("that key is revoked. Add a new one with: 1key add <provider>")
	ErrBadName            = errors.New("a name can have up to 40 letters (a-z), digits, '-' and '_', and starts with a letter")
	ErrKeyEmpty           = errors.New("the key is empty. Paste the API key from your provider and try again")
	ErrKeyTooShort        = errors.New("the key is too short (fewer than 8 characters). Paste the whole API key and try again")
	ErrKeyTooLong         = errors.New("the key is too long (more than 8192 characters). Paste only the API key, not a file")
	ErrKeyBadChars        = errors.New("the key contains spaces or control characters. Paste only the key itself and try again")
	ErrIsPlaceholder      = errors.New("that is a 1Key placeholder, not a real key. Paste the key from your provider's dashboard")
	ErrBadProvider        = errors.New("unknown provider. Use one of: openai, anthropic, gemini, openrouter, custom")
	ErrBadAuth            = errors.New("1Key cannot send a key that way. Possible are: bearer, basic, x-api-key, x-goog-api-key, header:<Name> (a name that starts with X-, or one like Api-Key), query:<name>, authorization (the key alone) and authorization:<Word>")
	ErrBasicNeedsUser     = errors.New("this kind of key is sent together with a username, and the username is missing or not usable. Fill in the username, or enter both as username:key (for example myname:abc12345). If the website gave you a single token without a username, choose Authorization: Bearer under \"How the key is sent\"")
	ErrOneMethod          = errors.New("this provider takes its keys in one way only, and 1Key uses it")
	ErrBadHost            = errors.New("custom host must be a plain DNS name like api.example.com (HTTPS on port 443 is used)")
	ErrBadProject         = errors.New("project must be an existing directory")
	ErrPlaceholderUnknown = errors.New("no placeholder with that id. See them with: 1key list --placeholders")
	ErrKeyTampered        = errors.New("this key's saved address does not match the one it was encrypted with, so 1Key will not use or edit it. Expire it, delete it and add it again")
	ErrHostChanged        = errors.New("this key now goes to a different address than the one you were shown, so nothing was saved. Check the address before trying again")
	ErrInternal           = errors.New("1Key hit an internal error; nothing was changed. Run: 1key doctor")
)

var nameRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,39}$`)
var hostRE = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// Options configures a Service.
type Options struct {
	Logger *logx.Logger
	Now    func() time.Time
	// Binder ties strict-mode run keys to processes. Nil uses the OS
	// connection/process tables (internal/procpeer).
	Binder ProcessBinder
	// Replace lets Setup and Restore set aside a 1Key that can be opened.
	// Release is called just before anything is moved, to let go of its files.
	Replace bool
	Release func() error
}

// Service is the 1Key application service. It is safe for concurrent use.
type Service struct {
	restoredFrom time.Time // when the restored backup was made
	logAltered   bool      // the restored activity log did not pass its check
	trial        bool      // only tries out a backup, next to the real one
	dir          string
	st           *store.Store
	log          *logx.Logger
	now          func() time.Time

	mu  sync.RWMutex
	ukd *unlocked // nil while locked

	// cancelCh is closed (and replaced) on lock and on any revoke/remove so
	// in-flight proxied calls stop holding a key.
	cmu       sync.Mutex
	cancelCh  chan struct{}
	onLock    func()
	onCleaned func() // tests only: runs between cleaning a page and giving it out

	// Strict-mode run keys live only in memory (never in the datastore).
	binder ProcessBinder
	// ownProgram reports whether a process runs one of these files.
	ownProgram func(p procpeer.Proc, files []string) bool
	rmu        sync.Mutex
	runs       map[string]*runKey // token digest -> run key
	// session holds the digests of .env virtual keys issued since the last
	// unlock, with their expiry. It is memory only: locking or stopping 1Key
	// ends them all, and editing the database cannot extend one.
	session map[string]liveKey // token digest -> entry
	// channel authenticates this process to the CLI (channel.go). It stays
	// after a lock so `1key unlock` can be sealed too; it opens no API key.
	channel []byte

	agents      agentState
	askPatience time.Duration
	lockCount   atomic.Uint64 // grows with every lock
	idle        idleClock
}

// SetOnLock registers a callback run after Lock (e.g. drop pooled upstream
// connections).
func (s *Service) SetOnLock(fn func()) { s.cmu.Lock(); s.onLock = fn; s.cmu.Unlock() }

func (s *Service) cancelChan() chan struct{} {
	s.cmu.Lock()
	defer s.cmu.Unlock()
	if s.cancelCh == nil {
		s.cancelCh = make(chan struct{})
	}
	return s.cancelCh
}

// cancelInFlight aborts every in-flight proxied call.
func (s *Service) cancelInFlight() {
	s.cmu.Lock()
	if s.cancelCh != nil {
		close(s.cancelCh)
	}
	s.cancelCh = make(chan struct{})
	s.cmu.Unlock()
}

type unlocked struct {
	core *vault.Core
	cust *audit.KeyCustodian
	app  *audit.Appender
	root *audit.PassphraseRootProvider
}

func (u *unlocked) close() {
	if u == nil {
		return
	}
	_ = u.core.Close() // also closes the KEK provider (wipes KEKs)
	_ = u.cust.Close()
	_ = u.root.Close()
}

// DefaultDataDir returns the per-user data directory (overridable with
// ONEKEY_HOME).
func DefaultDataDir() (string, error) {
	if d := os.Getenv("ONEKEY_HOME"); strings.TrimSpace(d) != "" {
		return filepath.Abs(d)
	}
	d, err := userDataDir()
	if err != nil {
		return "", errors.New("could not find your user config directory; set ONEKEY_HOME to a folder for 1Key data")
	}
	return d, nil
}

// ErrForeignDataDir is returned for a data directory that belongs to another
// 1Key product (for example the 1api-core server, whose store uses a
// different, incompatible v3 migration).
var ErrForeignDataDir = errors.New("this folder holds a 1API datastore (1api.db), not 1Key data. Use a separate folder: unset ONEKEY_HOME or point it at an empty directory")

// ErrSchemaMismatch is returned when the datastore's migration ledger does not
// match 1Key's.
var ErrSchemaMismatch = errors.New("this datastore was created by a different 1API build (its schema does not match 1Key's onekey_v1). 1Key refuses to open it; use a separate data folder (ONEKEY_HOME)")

// foreignDataDir reports whether dir contains another 1Key product's store.
func foreignDataDir(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, "1api.db"))
	return err == nil
}

// IsInitialized reports whether dir holds a 1Key that can be opened: its
// datastore and both key items. Without them nothing in it can ever be read.
func IsInitialized(dir string) bool {
	for _, f := range []string{DBFileName, filepath.Join("keys", kekItemFile), filepath.Join("keys", rootItemFile)} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil && !errors.Is(err, os.ErrPermission) {
			return false
		}
	}
	return true
}

// HasRemains reports parts of a 1Key in dir that has lost others. A setup
// that stopped halfway is not that: it held nothing yet.
func HasRemains(dir string) bool {
	if IsInitialized(dir) {
		return false
	}
	if _, err := os.Stat(filepath.Join(dir, DBFileName)); err == nil {
		return true
	}
	if unfinished, _ := filepath.Glob(filepath.Join(dir, setupPrefix+"*")); len(unfinished) > 0 {
		return false
	}
	keys, err := os.Lstat(filepath.Join(dir, "keys"))
	if err != nil {
		return false
	}
	_, err1 := os.Stat(filepath.Join(dir, "keys", kekItemFile))
	_, err2 := os.Stat(filepath.Join(dir, "keys", rootItemFile))
	return !keys.IsDir() || err1 == nil || err2 == nil
}

func storeConfig(dir string) store.Config {
	return store.Config{Path: filepath.Join(dir, DBFileName), BusyTimeout: 5 * time.Second, RecoverCrash: true}
}

const setupPrefix = DBFileName + "-setup-"

// Init sets up a new 1Key in dir, protected by passphrase. It refuses if dir
// holds one already, or what is left of one.
func Init(ctx context.Context, dir string, passphrase []byte) error {
	if HasRemains(dir) && !foreignDataDir(dir) {
		return ErrDamaged
	}
	return Setup(ctx, dir, passphrase, Options{})
}

// Setup is Init that sets aside what is left of an earlier 1Key, and with
// opts.Replace also one that can be opened.
func Setup(ctx context.Context, dir string, passphrase []byte, opts Options) error {
	if err := checkNewPassphrase(passphrase); err != nil {
		return err
	}
	if foreignDataDir(dir) {
		return ErrForeignDataDir
	}
	if IsInitialized(dir) && !opts.Replace {
		return ErrAlreadyInitialized
	}
	return install(dir, opts, func(tmp string) error { return create(ctx, tmp, passphrase) })
}

// install lets build make a complete 1Key in a folder of its own and moves it
// into dir only when that worked. The datastore goes last: until then dir
// does not count as set up, so stopping at any moment leaves either the old
// state or the new one, at the latest after SettleReplace.
func install(dir string, opts Options, build func(tmp string) error) (retErr error) {
	// Only ever change permissions on a folder that is (or is about to
	// become) 1Key's own data folder (see checkOwnDataDir).
	if err := checkOwnDataDir(dir); err != nil {
		return err
	}
	_, statErr := os.Stat(dir)
	createdDir := errors.Is(statErr, os.ErrNotExist)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return errors.New("could not create the 1Key data directory; check permissions or set ONEKEY_HOME")
	}
	tmp := filepath.Join(dir, setupPrefix+RandomToken()[:12])
	defer func() {
		_ = os.RemoveAll(tmp)
		if retErr != nil && createdDir {
			_ = os.Remove(dir) // only if empty
		}
	}()
	if err := hardenDataPath(dir, true); err != nil {
		return dataDirPermissionError(dir, err)
	}
	if err := os.Mkdir(tmp, 0o700); err != nil {
		return errors.New("could not write to the 1Key data directory " + dir)
	}
	if err := hardenDataPath(tmp, true); err != nil {
		return dataDirPermissionError(tmp, err)
	}
	if err := build(tmp); err != nil {
		return err
	}
	if st, err := os.Stat(filepath.Join(tmp, DBFileName+"-wal")); err == nil && st.Size() > 0 {
		return ErrInternal // the datastore file alone would not be complete
	}
	if err := hardenDataTree(tmp); err != nil {
		return dataDirPermissionError(tmp, err)
	}
	if opts.Release != nil {
		if err := opts.Release(); err != nil {
			return err
		}
	}
	if err := SettleReplace(dir); err != nil { // of an earlier time
		return err
	}
	defer func() {
		if err := SettleReplace(dir); err != nil && retErr != nil {
			retErr = err
		}
	}()
	if err := setAside(dir, opts.Replace, tmp); err != nil {
		return err
	}
	failed := errors.New("could not write to the 1Key data directory " + dir)
	for _, f := range []string{"keys", DBFileName + "-integrity.v1.json", channelFile} {
		if err := replaceFile(filepath.Join(tmp, f), filepath.Join(dir, f)); err != nil && !(errors.Is(err, os.ErrNotExist) && f != "keys") {
			return failed
		}
	}
	if replaceFile(filepath.Join(tmp, DBFileName), filepath.Join(dir, DBFileName)) != nil {
		return failed // nothing is lost: the rest counts as an unfinished setup
	}
	return nil
}

// create makes a datastore, the audit signing root and the vault KEK in dir.
func create(ctx context.Context, dir string, passphrase []byte) error {
	cfg := storeConfig(dir)
	if err := store.Init(ctx, cfg); err != nil {
		return ErrInternal
	}
	st, err := store.Open(ctx, cfg)
	if err != nil {
		return ErrInternal
	}
	defer func() { _ = st.Close() }()
	if err := audit.Migrate(ctx, st); err != nil {
		return ErrInternal
	}
	root, err := audit.NewPassphraseRootProvider(dir, passphrase)
	if err != nil {
		return ErrInternal
	}
	defer func() { _ = root.Close() }()
	cust, err := audit.InitializeKeyCustodian(ctx, audit.KeyCustodianConfig{Store: st, Provider: root})
	if err != nil {
		return ErrInternal
	}
	defer func() { _ = cust.Close() }()
	app, err := audit.NewAppender(cust)
	if err != nil {
		return ErrInternal
	}
	kek, err := keyprovider.NewPassphraseProvider(keyprovider.ProviderOptions{Kind: keyprovider.KindPassphrase, DataDir: dir, UnlockMaterial: passphrase})
	if err != nil {
		return ErrInternal
	}
	core, err := vault.NewCore(ctx, st, kek, vault.CoreOptions{})
	if err != nil {
		_ = kek.Close()
		return ErrInternal
	}
	defer func() { _ = core.Close() }()
	info, err := kek.CreateKEK(ctx, 1)
	if err != nil {
		return ErrInternal
	}
	hook := auditHook(app, time.Now, "onekey.init", map[string]any{"kek": "passphrase (Argon2id)"})
	if _, err := core.InitializeKEKMeta(ctx, info, hook); err != nil {
		return ErrInternal
	}
	return nil
}

// installFiles belong to one set of saved keys, with the keys folder. The
// datastore is the first to be moved away and the last to be put in place, so
// whether there is one tells how far an interrupted replacement got.
var installFiles = []string{DBFileName, "keys", DBFileName + "-wal", DBFileName + "-shm", DBFileName + "-journal", DBFileName + ".lock", DBFileName + "-integrity.v1.json",
	channelFile, passChangeFile, recoveryFile}

// partSuffix marks a set-aside folder until the new 1Key is in place.
const partSuffix = ".part"

// setAside moves what is left of an earlier 1Key in dir into a folder of its
// own, so that a new start is always possible. Nothing is deleted: with the
// right missing piece, old files may still be worth something. A 1Key that
// can be opened is moved only if replace is set. SettleReplace must follow: it
// keeps the move once the new 1Key is there, and takes it back otherwise.
// Unfinished setups other than keep hold nothing and are removed.
func setAside(dir string, replace bool, keep string) error {
	if IsInitialized(dir) && !replace {
		return ErrAlreadyInitialized
	}
	_ = os.Remove(filepath.Join(dir, "keys")) // only if empty
	to := ""
	for _, f := range installFiles {
		from := filepath.Join(dir, f)
		if _, err := os.Lstat(from); err != nil {
			continue
		}
		if to == "" {
			to = filepath.Join(dir, asidePrefix+time.Now().Format("2006-01-02")+"-"+RandomToken()[:8]+partSuffix)
			if err := os.Mkdir(to, 0o700); err != nil {
				return errors.New("could not move old 1Key files out of the way in " + dir)
			}
		}
		if err := replaceFile(from, filepath.Join(to, f)); err != nil {
			return errors.New("could not move old 1Key files out of the way in " + dir + " (are they open in another program?). Nothing was changed")
		}
	}
	old, _ := filepath.Glob(filepath.Join(dir, setupPrefix+"????????????"))
	for _, d := range old {
		if d != keep {
			_ = os.RemoveAll(d)
		}
	}
	return nil
}

// SettleReplace ends a replacement that was stopped halfway, by an error or
// because 1Key was killed: with the new 1Key in place the old one stays set
// aside, otherwise the old one is put back. Call it only when no other 1Key
// works on dir.
func SettleReplace(dir string) error {
	parts, _ := filepath.Glob(filepath.Join(dir, asidePrefix+"*"+partSuffix))
	for _, part := range parts {
		left, err := os.ReadDir(part)
		if err != nil {
			return errors.New("could not read " + part)
		}
		if len(left) == 0 {
			_ = os.Remove(part)
			continue
		}
		if _, err := os.Lstat(filepath.Join(dir, DBFileName)); err == nil {
			if err := replaceFile(part, strings.TrimSuffix(part, partSuffix)); err != nil {
				return errors.New("could not rename " + part)
			}
			continue
		}
		for i := len(installFiles) - 1; i >= 0; i-- { // the datastore last
			from, to := filepath.Join(part, installFiles[i]), filepath.Join(dir, installFiles[i])
			if _, err := os.Lstat(from); err != nil {
				continue
			}
			// What is there now belongs to the new 1Key, never used yet.
			if err := patiently(func() error { return os.RemoveAll(to) }); err != nil {
				return errors.New("could not put your earlier 1Key back: " + to + " is in use. Close the program that has it open and start 1Key again")
			}
			if err := replaceFile(from, to); err != nil {
				return errors.New("could not put your earlier 1Key back from " + part + ". Close the program that has it open and start 1Key again")
			}
		}
		_ = os.Remove(part)
	}
	return nil
}

// Open opens an initialized data directory in the LOCKED state.
func Open(ctx context.Context, dir string, opts Options) (*Service, error) {
	if foreignDataDir(dir) {
		return nil, ErrForeignDataDir
	}
	if HasRemains(dir) {
		return nil, ErrDamaged
	}
	if !IsInitialized(dir) {
		return nil, ErrNotInitialized
	}
	// Existing folders are hardened too, before the datastore is opened.
	if err := hardenDataTree(dir); err != nil {
		return nil, dataDirPermissionError(dir, err)
	}
	st, err := store.Open(ctx, storeConfig(dir))
	if err != nil {
		if errors.Is(err, store.ErrStoreSchemaInvalid) || errors.Is(err, store.ErrStoreSchemaMigrationRequired) {
			return nil, ErrSchemaMismatch
		}
		if errors.Is(err, store.ErrStoreLocked) {
			return nil, ErrInUse
		}
		for _, e := range []error{store.ErrStoreCorrupt, store.ErrStoreIO, store.ErrStoreNotInitialized, store.ErrStoreStateWithoutDatastore, store.ErrStoreSchemaMissing} {
			if errors.Is(err, e) {
				return nil, ErrDamaged
			}
		}
		return nil, errors.New("could not open 1Key's data in " + dir + ". Check that your account may read and change that folder")
	}
	lg := opts.Logger
	if lg == nil {
		lg = logx.Discard()
	}
	// store.Open may create WAL/SHM sidecars; harden everything present so
	// files created by this open also carry the protected DACL.
	if err := hardenDataTree(dir); err != nil {
		_ = st.Close()
		return nil, dataDirPermissionError(dir, err)
	}
	// Only now is it certain that no other 1Key uses this folder.
	if err := finishPassphraseChange(dir); err != nil {
		_ = st.Close()
		return nil, err
	}
	for _, kind := range []string{"-backup-", "-trial-", "-setup-"} { // left by a crash
		old, _ := filepath.Glob(filepath.Join(dir, DBFileName+kind+"????????????"))
		for _, f := range old {
			_ = os.RemoveAll(f)
		}
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	binder := opts.Binder
	if binder == nil {
		binder = osBinder{}
	}
	return &Service{dir: dir, st: st, log: lg, now: now, binder: binder, ownProgram: isOwnProgram, askPatience: askPatience, idle: idleClock{now: now}}, nil
}

// DataDir returns the service data directory.
func (s *Service) DataDir() string { return s.dir }

// Unlock derives keys from passphrase and unlocks the vault and audit signer.
func (s *Service) Unlock(ctx context.Context, passphrase []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ukd != nil {
		return nil
	}
	if err := finishPassphraseChange(s.dir); err != nil {
		return err
	}
	kb, err1 := os.ReadFile(filepath.Join(s.dir, "keys", kekItemFile))
	rb, err2 := os.ReadFile(filepath.Join(s.dir, "keys", rootItemFile))
	if err1 != nil || err2 != nil || !keyprovider.IsPassphraseItem(kb) || !audit.IsRootItem(rb) {
		return ErrDamaged
	}
	root, err := audit.NewPassphraseRootProvider(s.dir, passphrase)
	if err != nil {
		return ErrWrongPassphrase
	}
	cust, err := audit.OpenKeyCustodian(ctx, audit.KeyCustodianConfig{Store: s.st, Provider: root})
	if err != nil {
		_ = root.Close()
		return s.wrongOrDamaged(ctx, passphrase)
	}
	app, err := audit.NewAppender(cust)
	if err != nil {
		_ = cust.Close()
		_ = root.Close()
		return ErrInternal
	}
	kek, err := keyprovider.NewPassphraseProvider(keyprovider.ProviderOptions{Kind: keyprovider.KindPassphrase, DataDir: s.dir, UnlockMaterial: passphrase})
	if err != nil {
		_ = cust.Close()
		_ = root.Close()
		return ErrInternal
	}
	core, err := vault.NewCore(ctx, s.st, kek, vault.CoreOptions{Now: s.now})
	if err != nil {
		_ = kek.Close()
		_ = cust.Close()
		_ = root.Close()
		return ErrInternal
	}
	info, err := core.Unlock(ctx)
	if err != nil {
		_ = core.Close()
		_ = cust.Close()
		_ = root.Close()
		return s.wrongOrDamaged(ctx, passphrase)
	}
	u := &unlocked{core: core, cust: cust, app: app, root: root}
	// On its own: if it fails, what is saved can still be used as before.
	if err := s.st.WriteTx(ctx, func(tx *sql.Tx) error {
		// First: a foreign rule on a table would go with the old table, unseen.
		if err := checkDatabaseRules(ctx, tx); err != nil {
			return err // found again below, which stops the unlocking
		}
		done, err := store.UpgradeOnekeyTables(ctx, tx)
		if err != nil || !done {
			return err
		}
		return appendAuditTx(ctx, tx, app, s.now, "onekey.tables_upgraded", map[string]any{})
	}); err != nil {
		s.log.Warn("onekey.tables_not_upgraded")
	}
	// Virtual keys never outlive a session: close any left from the last one.
	var changed error
	if err := s.st.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE onekey_placeholders SET revoked_at = ? WHERE revoked_at IS NULL`, s.ts()); err != nil {
			return err
		}
		// Also covers keys expired or replaced by earlier versions.
		changed = s.sealUp(ctx, tx, "")
		return changed
	}); err != nil {
		u.close()
		if errors.Is(changed, ErrDatabaseChanged) {
			return ErrDatabaseChanged
		}
		return ErrInternal
	}
	ch, err := loadChannelKey(ctx, kek, s.dir, info.KekVersion, true)
	if err != nil {
		u.close()
		return ErrInternal
	}
	s.rmu.Lock()
	s.channel = ch
	s.rmu.Unlock()
	s.ukd = u
	s.Touch()
	debug.FreeOSMemory() // hand Argon2's large work buffers back at once
	return nil
}

// wrongOrDamaged tells why unlocking failed: a passphrase that opens the key
// item is right, so something else is broken.
func (s *Service) wrongOrDamaged(ctx context.Context, pass []byte) error {
	kp, err := keyprovider.NewPassphraseProvider(keyprovider.ProviderOptions{Kind: keyprovider.KindPassphrase, DataDir: s.dir, UnlockMaterial: pass})
	if err != nil {
		return ErrWrongPassphrase
	}
	defer kp.Close()
	if _, err := kp.Unlock(ctx, 1); err != nil {
		return ErrWrongPassphrase
	}
	return ErrDamaged
}

// AuditEvent appends a signed audit row when unlocked; otherwise it goes to
// the redacted log.
func (s *Service) AuditEvent(ctx context.Context, event string, details map[string]any) {
	s.mu.RLock()
	u := s.ukd
	var err error
	if u != nil {
		err = s.st.WriteTx(ctx, func(tx *sql.Tx) error { return appendAuditTx(ctx, tx, u.app, s.now, event, details) })
	}
	s.mu.RUnlock()
	if u == nil || err != nil {
		s.log.Warn(event, logx.Any("details", details))
	}
}

// VerifyPassphrase checks pass against the vault KEK item without changing
// any state. Used to confirm destructive operations.
func (s *Service) VerifyPassphrase(ctx context.Context, pass []byte) error {
	// Use the active KEK version recorded in vault metadata rather than a
	// hardcoded version.
	kekVersion, err := s.kekVersion(ctx)
	if err != nil {
		return err
	}
	kp, err := keyprovider.NewPassphraseProvider(keyprovider.ProviderOptions{Kind: keyprovider.KindPassphrase, DataDir: s.dir, UnlockMaterial: pass})
	if err != nil {
		return ErrWrongPassphrase
	}
	defer debug.FreeOSMemory()
	defer kp.Close()
	if _, err := kp.Unlock(ctx, kekVersion); err != nil {
		return ErrWrongPassphrase
	}
	return nil
}

func (s *Service) kekVersion(ctx context.Context) (uint32, error) {
	var v int64
	if err := s.st.WriteTx(ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT kek_version FROM vault_kek_meta WHERE id = 1`).Scan(&v)
	}); err != nil || v < 1 || v > math.MaxUint32 {
		return 0, ErrInternal
	}
	return uint32(v), nil
}

// Lock wipes all key material from memory. Proxied calls fail until Unlock.
func (s *Service) Lock() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lockHeld()
}

func (s *Service) lockHeld() {
	s.ukd.close()
	s.ukd = nil
	s.lockCount.Add(1)
	s.clearRuns()
	s.clearSession()
	s.endAllAgents()
	if !s.trial { // the list is shared by the whole program
		redaction.Default().Clear()
	}
	s.cancelInFlight()
	s.cmu.Lock()
	fn := s.onLock
	s.cmu.Unlock()
	if fn != nil {
		fn()
	}
}

// Locked reports whether the service is locked.
func (s *Service) Locked() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ukd == nil
}

// Close locks and closes the datastore, then re-applies the protected data
// folder permissions because closing can rewrite the datastore manifest.
func (s *Service) Close() error {
	s.Lock()
	err := s.st.Close()
	if herr := hardenDataTree(s.dir); herr != nil && err == nil {
		err = dataDirPermissionError(s.dir, herr)
	}
	return err
}

func (s *Service) requireUnlocked() (*unlocked, error) {
	if s.ukd == nil {
		return nil, ErrLocked
	}
	return s.ukd, nil
}

// auditHook returns a vault TxHook that appends one signed audit row.
func auditHook(app *audit.Appender, now func() time.Time, event string, details map[string]any) vault.TxHook {
	return func(ctx context.Context, tx *sql.Tx) error {
		return appendAuditTx(ctx, tx, app, now, event, details)
	}
}

func appendAuditTx(ctx context.Context, tx *sql.Tx, app *audit.Appender, now func() time.Time, event string, details map[string]any) error {
	b, err := json.Marshal(details)
	if err != nil {
		return err
	}
	_, err = app.AppendTx(ctx, tx, audit.Event{
		Timestamp: now(), EventType: event, Actor: actorLocal,
		ScopeOrg: vault.ScopeOrgLocal, Purpose: purposeOne, Details: string(b),
	})
	return err
}

func (s *Service) ts() string { return s.now().UTC().Format(time.RFC3339Nano) }

// ---- keys ----

// AddKeyRequest adds a real key. Secret is wiped by the service after use.
type AddKeyRequest struct {
	Name     string
	Provider string
	Host     string // custom provider only
	Auth     string // custom provider only: see gateway.ParseAuthStyle
	Username string // optional; with basic auth it is put in front of the key
	Secret   []byte
}

// KeyInfo is the metadata-only view of a key. It never contains the key.
type KeyInfo struct {
	Name         string `json:"name"`
	Provider     string `json:"provider"`
	UpstreamHost string `json:"upstream_host"`
	AuthStyle    string `json:"auth_style"`
	Kind         string `json:"kind"` // "api" or "login"
	Status       string `json:"status"`
	Masked       string `json:"masked"`
	Placeholders int    `json:"active_placeholders"`
	CreatedAt    string `json:"created_at"`
	UpdatedAt    string `json:"updated_at"`
}

// MaskedKey is the only representation of a real key shown anywhere.
const MaskedKey = "••••••••"

// validBasic requires "username:password" with a non-empty username and a
// password of at least 8 bytes, so the password alone is long enough to be
// scrubbed from echoed responses.
func validBasic(b []byte) bool {
	i := bytes.IndexByte(b, ':')
	return i > 0 && len(b)-i-1 >= 8
}

// secretError returns a specific, actionable error for an unusable key
// instead of one combined message.
func secretError(b []byte) error {
	if len(b) == 0 {
		return ErrKeyEmpty
	}
	if len(b) > maxSecretLen {
		return ErrKeyTooLong
	}
	for _, c := range b {
		if c <= ' ' || c == 0x7f {
			return ErrKeyBadChars
		}
	}
	if len(b) < 8 {
		return ErrKeyTooShort
	}
	return nil
}

func normalizeSecret(b []byte) []byte {
	// trim surrounding whitespace/newlines in place without copying to a string
	start, end := 0, len(b)
	for start < end && (b[start] == ' ' || b[start] == '\t' || b[start] == '\r' || b[start] == '\n') {
		start++
	}
	for end > start && (b[end-1] == ' ' || b[end-1] == '\t' || b[end-1] == '\r' || b[end-1] == '\n') {
		end--
	}
	return b[start:end]
}

// isPlaceholder reports whether b starts with a 1Key placeholder prefix.
func isPlaceholder(b []byte) bool {
	return len(b) >= len(gateway.PlaceholderPrefix) && string(b[:len(gateway.PlaceholderPrefix)]) == gateway.PlaceholderPrefix
}

// hidesPlaceholder reports a user:placeholder pair.
func hidesPlaceholder(b []byte) bool {
	_, pass, ok := bytes.Cut(b, []byte(":"))
	return ok && isPlaceholder(pass)
}

// AddKey encrypts and stores a new key. The caller's Secret buffer is wiped.
func (s *Service) AddKey(ctx context.Context, req AddKeyRequest) (KeyInfo, error) {
	defer redaction.Wipe(req.Secret)
	if !nameRE.MatchString(req.Name) {
		return KeyInfo{}, ErrBadName
	}
	spec, err := resolveSpec(req.Provider, req.Host, req.Auth)
	if err != nil {
		return KeyInfo{}, err
	}
	secret := normalizeSecret(req.Secret)
	if err := secretError(secret); err != nil {
		return KeyInfo{}, err
	}
	if isPlaceholder(secret) {
		return KeyInfo{}, ErrIsPlaceholder
	}
	if spec.Auth == gateway.AuthBasic {
		if secret, err = withUsername(req.Username, secret); err != nil {
			return KeyInfo{}, err
		}
		defer redaction.Wipe(secret)
	}
	return s.storeKey(ctx, req.Name, spec, secret)
}

// withUsername returns username:key in a new buffer. The key may contain a
// colon itself, so a username that is given is always put in front, unless it
// is there already. Without one the key must be in that form.
func withUsername(username string, key []byte) ([]byte, error) {
	u := strings.TrimSpace(username)
	if strings.ContainsRune(u, ':') {
		return nil, ErrBasicNeedsUser
	}
	if u != "" && !bytes.HasPrefix(key, []byte(u+":")) {
		if isPlaceholder(key) {
			return nil, ErrIsPlaceholder
		}
		key = append([]byte(u+":"), key...)
	} else {
		key = append([]byte(nil), key...)
	}
	err := secretError(key)
	switch {
	case err != nil:
	case !validBasic(key):
		err = ErrBasicNeedsUser
	case hidesPlaceholder(key):
		err = ErrIsPlaceholder
	}
	if err != nil {
		redaction.Wipe(key)
		return nil, err
	}
	return key, nil
}

// storeKey encrypts and saves a checked secret under a new name.
func (s *Service) storeKey(ctx context.Context, name string, spec ProviderSpec, secret []byte) (KeyInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := s.requireUnlocked()
	if err != nil {
		return KeyInfo{}, err
	}
	if _, found, err := s.loadKey(ctx, name); err != nil {
		return KeyInfo{}, ErrInternal
	} else if found {
		return KeyInfo{}, ErrKeyExists
	}
	provID := vaultProviderID(name)
	rec, err := sealedRecord(name, spec.Provider, spec.Host, spec.Auth)
	if err != nil {
		return KeyInfo{}, err
	}
	if _, err := u.core.PutProvider(ctx, rec, auditHook(u.app, s.now, "onekey.provider_put", map[string]any{"key": name, "host": spec.Host})); err != nil {
		return KeyInfo{}, ErrInternal
	}
	ts := s.ts()
	var credID string
	_, err = u.core.ImportCredential(ctx, vault.ImportRequest{
		Actor: actorLocal, Purpose: purposeOne, ScopeOrg: vault.ScopeOrgLocal,
		ProviderID: provID, Label: name, Secret: secret, Expected: &rec,
	}, func(ctx context.Context, tx *sql.Tx) error {
		// The credential row was inserted in this tx; find its id by label.
		if err := tx.QueryRowContext(ctx, `SELECT credential_id FROM vault_credentials WHERE provider_id = ? AND status = 'active' AND credential_id NOT IN (SELECT credential_id FROM onekey_keys) ORDER BY created_at DESC LIMIT 1`, provID).Scan(&credID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO onekey_keys (name, credential_id, provider, upstream_host, auth_style, status, created_at, updated_at) VALUES (?,?,?,?,?,'active',?,?)`,
			name, credID, spec.Provider, spec.Host, spec.Auth, ts, ts); err != nil {
			return err
		}
		if err := appendAuditTx(ctx, tx, u.app, s.now, "onekey.key_added", map[string]any{"key": name, "provider": spec.Provider, "host": spec.Host}); err != nil {
			return err
		}
		return s.sealUp(ctx, tx, "")
	})
	if err != nil {
		return KeyInfo{}, ErrInternal
	}
	_ = redaction.RegisterSecretBytes(secret)
	k, _, err := s.loadKey(ctx, name)
	if err != nil {
		return KeyInfo{}, ErrInternal
	}
	return k, nil
}

type keyRow struct {
	KeyInfo
	credentialID string
}

func (s *Service) loadKey(ctx context.Context, name string) (KeyInfo, bool, error) {
	r, found, err := s.loadKeyRow(ctx, name)
	return r.KeyInfo, found, err
}

func (s *Service) loadKeyRow(ctx context.Context, name string) (keyRow, bool, error) {
	var r keyRow
	found := false
	err := s.st.WriteTx(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT name, credential_id, provider, upstream_host, auth_style, status, created_at, updated_at,
			(SELECT count(*) FROM onekey_placeholders p WHERE p.key_name = k.name AND p.revoked_at IS NULL)
			FROM onekey_keys k WHERE name = ?`, name).Scan(
			&r.Name, &r.credentialID, &r.Provider, &r.UpstreamHost, &r.AuthStyle, &r.Status, &r.CreatedAt, &r.UpdatedAt, &r.Placeholders)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		return nil
	})
	r.Masked, r.Kind = MaskedKey, kindOf(r.AuthStyle)
	return r, found, err
}

// ListKeys returns metadata for every key (never the key itself). Works
// while locked.
func (s *Service) ListKeys(ctx context.Context) ([]KeyInfo, error) {
	live := s.liveKeys()
	var out []KeyInfo
	err := s.st.WriteTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT name, provider, upstream_host, auth_style, status, created_at, updated_at
			FROM onekey_keys ORDER BY name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k KeyInfo
			if err := rows.Scan(&k.Name, &k.Provider, &k.UpstreamHost, &k.AuthStyle, &k.Status, &k.CreatedAt, &k.UpdatedAt); err != nil {
				return err
			}
			for _, v := range live {
				if strings.EqualFold(v.key, k.Name) {
					k.Placeholders++
				}
			}
			k.Masked, k.Kind = MaskedKey, kindOf(k.AuthStyle)
			out = append(out, k)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, ErrInternal
	}
	if out == nil {
		out = []KeyInfo{}
	}
	return out, nil
}

// RotateKey replaces the real key behind name. Existing placeholders keep
// working and use the new key immediately.
//
// shownHost is the destination the user was shown when they entered the new
// key. If the key's destination is anything else, nothing is saved.
func (s *Service) RotateKey(ctx context.Context, name, shownHost string, newSecret []byte) error {
	defer redaction.Wipe(newSecret)
	secret := normalizeSecret(newSecret)
	if err := secretError(secret); err != nil {
		return err
	}
	// Saving a stand-in would destroy the real key for good.
	if isPlaceholder(secret) {
		return ErrIsPlaceholder
	}
	return s.replaceSecret(ctx, name, shownHost, func(k keyRow, _ []byte) ([]byte, error) {
		if k.AuthStyle == authLogin {
			return nil, ErrIsLogin
		}
		if k.AuthStyle == gateway.AuthBasic && hidesPlaceholder(secret) {
			return nil, ErrIsPlaceholder
		}
		if k.AuthStyle == gateway.AuthBasic && !validBasic(secret) {
			return nil, ErrBasicNeedsUser
		}
		return append([]byte(nil), secret...), nil
	})
}

// KeyEdit is what the window can change about a saved key. What is empty stays.
type KeyEdit struct {
	Auth     string // see gateway.ParseAuthStyle
	Username string
	Secret   []byte // wiped
}

// EditKey changes a key in place. Many websites show a key only once, so its
// username and the way it is sent can be put right without having it again.
// The address it goes to cannot be changed.
func (s *Service) EditKey(ctx context.Context, name, shownHost string, e KeyEdit) error {
	defer redaction.Wipe(e.Secret)
	secret := normalizeSecret(e.Secret)
	if len(secret) > 0 {
		if err := secretError(secret); err != nil {
			return err
		}
		if isPlaceholder(secret) {
			return ErrIsPlaceholder
		}
	}
	if e.Auth != "" {
		spec, err := resolveSpec("custom", shownHost, e.Auth)
		if err != nil {
			return err
		}
		e.Auth = spec.Auth
	}
	return s.rewriteSecret(ctx, name, shownHost, e.Auth, true, func(k keyRow, old []byte) ([]byte, error) {
		if k.AuthStyle == authLogin {
			return nil, ErrIsLogin
		}
		style, user := cmp.Or(e.Auth, k.AuthStyle), strings.TrimSpace(e.Username)
		if style != k.AuthStyle && k.Provider != "custom" {
			return nil, ErrOneMethod
		}
		if len(secret) == 0 && style == k.AuthStyle && (user == "" || style != gateway.AuthBasic) {
			return nil, ErrNoChange
		}
		had, key, _ := bytes.Cut(old, []byte(":"))
		if k.AuthStyle != gateway.AuthBasic {
			had, key = nil, old
		}
		if len(secret) > 0 {
			key = secret
		}
		if style != gateway.AuthBasic {
			return append([]byte(nil), key...), nil
		}
		return withUsername(cmp.Or(user, string(had)), key)
	})
}

// replaceSecret swaps a saved secret for what build makes of the old one.
func (s *Service) replaceSecret(ctx context.Context, name, shownHost string, build func(k keyRow, old []byte) ([]byte, error)) error {
	return s.rewriteSecret(ctx, name, shownHost, "", true, build)
}

// rewriteSecret is replaceSecret; auth is the new way to send it, or empty;
// anew is false when the login itself stays the same, so that what was opened
// with it can stay open.
func (s *Service) rewriteSecret(ctx context.Context, name, shownHost, auth string, anew bool, build func(k keyRow, old []byte) ([]byte, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := s.requireUnlocked()
	if err != nil {
		return err
	}
	k, found, err := s.loadKeyRow(ctx, name)
	if err != nil {
		return ErrInternal
	}
	if !found {
		return ErrKeyNotFound
	}
	if k.Status != "active" {
		return ErrKeyRevoked
	}
	if !strings.EqualFold(shownHost, k.UpstreamHost) {
		return ErrHostChanged
	}
	// The new key is encrypted for exactly the address shown, and the old one
	// must have been too.
	rec, err := sealedRecord(name, k.Provider, k.UpstreamHost, k.AuthStyle)
	if err != nil {
		return err
	}
	_, use, err := u.core.DecryptForUse(ctx, vault.DecryptRequest{
		Actor: actorLocal, Purpose: purposeOne, ScopeOrg: vault.ScopeOrgLocal, CredentialID: k.credentialID,
	}, func(ctx context.Context, tx *sql.Tx) error { return checkDatabaseRules(ctx, tx) })
	if err != nil {
		return ErrKeyTampered
	}
	if !use.SealedFor(rec) {
		use.Release()
		return ErrKeyTampered
	}
	var secret []byte
	var berr error
	if err := use.Use(func(old []byte) error { secret, berr = build(k, old); return nil }); err != nil {
		return ErrInternal
	}
	if berr != nil {
		return berr
	}
	defer redaction.Wipe(secret)
	if k.AuthStyle == authLogin && anew {
		// Pages signed in with the old login still show it, and from now on
		// only the new one would be removed from them. It may also be another
		// account. So the pages close and agents have to ask again. This comes
		// before the change: nobody can read a page with the new login while
		// the old permission still stands.
		s.forgetItem(name)
	}
	ts := s.ts()
	style, event := k.AuthStyle, "onekey.key_rotated"
	if auth != "" && auth != style {
		style, event = auth, "onekey.key_method"
		if rec, err = sealedRecord(name, k.Provider, k.UpstreamHost, style); err != nil {
			return err
		}
	}
	// One transaction: the way a key is sent is sealed into it, so a new way
	// without the newly sealed key would make it unusable.
	if err := s.st.WriteTx(ctx, func(tx *sql.Tx) error {
		if style != k.AuthStyle {
			if _, err := u.core.PutProviderTx(ctx, tx, rec); err != nil {
				return err
			}
		}
		if _, err := u.core.RotateCredentialTx(ctx, tx, vault.RotateRequest{
			Actor: actorLocal, Purpose: purposeOne, ScopeOrg: vault.ScopeOrgLocal, CredentialID: k.credentialID, NewSecret: secret, Expected: &rec,
		}); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE onekey_keys SET auth_style = ?, updated_at = ? WHERE name = ?`, style, ts, name); err != nil {
			return err
		}
		if anew {
			if err := appendAuditTx(ctx, tx, u.app, s.now, event, map[string]any{"key": name}); err != nil {
				return err
			}
		}
		return s.sealUp(ctx, tx, "")
	}); err != nil {
		return ErrInternal
	}
	_ = redaction.RegisterSecretBytes(secret)
	return nil
}

// RevokeKey revokes the key and every placeholder bound to it, immediately.
func (s *Service) RevokeKey(ctx context.Context, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revokeKeyLocked(ctx, name, false)
}

// RemoveKey revokes the key and removes it (and its placeholders) from 1Key.
// Its stored ciphertext and wrapped data key are overwritten.
func (s *Service) RemoveKey(ctx context.Context, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revokeKeyLocked(ctx, name, true)
}

func (s *Service) revokeKeyLocked(ctx context.Context, name string, remove bool) error {
	defer s.cancelInFlight()
	u, err := s.requireUnlocked()
	if err != nil {
		return err
	}
	k, found, err := s.loadKeyRow(ctx, name)
	if err != nil {
		return ErrInternal
	}
	if !found {
		return ErrKeyNotFound
	}
	ts := s.ts()
	finish := func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE onekey_placeholders SET revoked_at = ? WHERE key_name = ? AND revoked_at IS NULL`, ts, name); err != nil {
			return err
		}
		event := "onekey.key_revoked"
		if remove {
			event = "onekey.key_removed"
			if _, err := tx.ExecContext(ctx, `DELETE FROM onekey_placeholders WHERE key_name = ?`, name); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM onekey_keys WHERE name = ?`, name); err != nil {
				return err
			}
		} else if _, err := tx.ExecContext(ctx, `UPDATE onekey_keys SET status = 'revoked', updated_at = ? WHERE name = ?`, ts, name); err != nil {
			return err
		}
		// Expiring is final: the encrypted key itself is destroyed.
		if err := appendAuditTx(ctx, tx, u.app, s.now, event, map[string]any{"key": name}); err != nil {
			return err
		}
		return s.sealUp(ctx, tx, vaultProviderID(name))
	}
	s.forgetItem(name) // first, like when a login is edited
	if k.Status == "active" {
		_, err = u.core.RevokeLocal(ctx, vault.RevokeLocalRequest{
			Actor: actorLocal, Purpose: purposeOne, ScopeOrg: vault.ScopeOrgLocal, CredentialID: k.credentialID, ReasonCode: "user_revoked",
		}, finish)
	} else {
		err = s.st.WriteTx(ctx, func(tx *sql.Tx) error { return finish(ctx, tx) })
	}
	if err != nil {
		return ErrInternal
	}
	s.dropSessions(func(v liveKey) bool { return strings.EqualFold(v.key, name) })
	s.dropRunsForKey(ctx, u, name)
	s.forgetItem(name)
	return nil
}

// ---- placeholders ----

// PlaceholderInfo is the metadata view of a placeholder (hint only).
type PlaceholderInfo struct {
	ID        string `json:"id"`
	Hint      string `json:"hint"`
	KeyName   string `json:"key"`
	Project   string `json:"project"`
	CreatedAt string `json:"created_at"`
	ExpiresAt string `json:"expires_at,omitempty"`
	RevokedAt string `json:"revoked_at,omitempty"`
	Status    string `json:"status"`
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func newPlaceholderToken() (string, error) {
	b := make([]byte, 30)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return gateway.PlaceholderPrefix + strings.ToLower(b32.EncodeToString(b)), nil
}

func tokenDigest(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

// IsPlaceholderShape reports whether s looks like a 1Key placeholder.
func IsPlaceholderShape(s string) bool {
	if len(s) != 3+48 || !strings.HasPrefix(s, gateway.PlaceholderPrefix) {
		return false
	}
	for _, c := range s[3:] {
		if !(c >= 'a' && c <= 'z' || c >= '2' && c <= '7') {
			return false
		}
	}
	return true
}

// NormalizeProject returns the absolute, cleaned project directory.
func NormalizeProject(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", ErrBadProject
	}
	st, err := os.Stat(abs)
	if err != nil || !st.IsDir() {
		return "", ErrBadProject
	}
	return filepath.Clean(abs), nil
}

// IssuePlaceholder creates a new placeholder for key+project and revokes any
// earlier active placeholder for the same pair. ttl 0 means the 12-hour default.
// The returned token is the only copy; it is not a secret outside 1Key.
func (s *Service) IssuePlaceholder(ctx context.Context, keyName, project string, ttl time.Duration) (string, PlaceholderInfo, error) {
	return s.issuePlaceholder(ctx, keyName, project, ttl, true)
}

// Every virtual key expires: after DefaultPlaceholderTTL unless a shorter or
// longer time is chosen, and always when 1Key locks or stops.
const (
	DefaultPlaceholderTTL = 12 * time.Hour
	MaxPlaceholderTTL     = 7 * 24 * time.Hour
)

// liveKey is one .env virtual key that works right now.
type liveKey struct {
	id, key, project, hint, created string
	expires                         time.Time
}

// dropSessions ends matching virtual keys and reports how many.
func (s *Service) dropSessions(match func(liveKey) bool) int {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	n := 0
	for d, v := range s.session {
		if match(v) {
			delete(s.session, d)
			n++
		}
	}
	return n
}

// liveKeys returns the working virtual keys by id.
func (s *Service) liveKeys() map[string]liveKey {
	now := s.now()
	s.dropSessions(func(v liveKey) bool { return !now.Before(v.expires) })
	s.rmu.Lock()
	defer s.rmu.Unlock()
	out := map[string]liveKey{}
	for _, v := range s.session {
		out[v.id] = v
	}
	return out
}

func (s *Service) inSession(digest string) bool {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	v, ok := s.session[digest]
	return ok && s.now().Before(v.expires)
}

func (s *Service) clearSession() {
	s.rmu.Lock()
	s.session = nil
	s.rmu.Unlock()
}

func (s *Service) issuePlaceholder(ctx context.Context, keyName, project string, ttl time.Duration, revokeOld bool) (string, PlaceholderInfo, error) {
	if ttl < 0 || ttl > MaxPlaceholderTTL {
		return "", PlaceholderInfo{}, errors.New("a virtual key can last at most 7 days")
	}
	if ttl == 0 {
		ttl = DefaultPlaceholderTTL
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := s.requireUnlocked()
	if err != nil {
		return "", PlaceholderInfo{}, err
	}
	if strings.TrimSpace(project) == "" || len(project) > 4096 {
		return "", PlaceholderInfo{}, ErrBadProject
	}
	k, found, err := s.loadKey(ctx, keyName)
	if err != nil {
		return "", PlaceholderInfo{}, ErrInternal
	}
	if !found {
		return "", PlaceholderInfo{}, ErrKeyNotFound
	}
	if k.Status != "active" {
		return "", PlaceholderInfo{}, ErrKeyRevoked
	}
	tok, err := newPlaceholderToken()
	if err != nil {
		return "", PlaceholderInfo{}, ErrInternal
	}
	idb := make([]byte, 8)
	if _, err := rand.Read(idb); err != nil {
		return "", PlaceholderInfo{}, ErrInternal
	}
	info := PlaceholderInfo{
		ID: "ph_" + hex.EncodeToString(idb), Hint: tok[:7] + "…", KeyName: keyName, Project: project,
		CreatedAt: s.ts(), Status: "active",
	}
	expires := s.now().Add(ttl)
	info.ExpiresAt = expires.UTC().Format(time.RFC3339Nano)
	err = s.st.WriteTx(ctx, func(tx *sql.Tx) error {
		if revokeOld {
			if _, err := tx.ExecContext(ctx, `UPDATE onekey_placeholders SET revoked_at = ? WHERE key_name = ? AND project = ? AND revoked_at IS NULL`, info.CreatedAt, keyName, project); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO onekey_placeholders (id, token_sha256, token_hint, key_name, project, created_at, expires_at) VALUES (?,?,?,?,?,?,?)`,
			info.ID, tokenDigest(tok), info.Hint, keyName, project, info.CreatedAt, info.ExpiresAt); err != nil {
			return err
		}
		return appendAuditTx(ctx, tx, u.app, s.now, "onekey.placeholder_issued", map[string]any{"key": keyName, "project": project, "placeholder_id": info.ID, "expires_at": info.ExpiresAt})
	})
	if err != nil {
		return "", PlaceholderInfo{}, ErrInternal
	}
	if revokeOld {
		s.dropSessions(func(v liveKey) bool { return strings.EqualFold(v.key, keyName) && v.project == project })
	}
	s.liveKeys() // forget expired ones
	s.rmu.Lock()
	if s.session == nil {
		s.session = map[string]liveKey{}
	}
	s.session[tokenDigest(tok)] = liveKey{id: info.ID, key: keyName, project: project, hint: info.Hint, created: info.CreatedAt, expires: expires}
	s.rmu.Unlock()
	return tok, info, nil
}

// ListPlaceholders lists placeholders (hint only). Works while locked.
func (s *Service) ListPlaceholders(ctx context.Context) ([]PlaceholderInfo, error) {
	live := s.liveKeys()
	now := s.now()
	var out []PlaceholderInfo
	err := s.st.WriteTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id, token_hint, key_name, project, created_at, COALESCE(expires_at,''), COALESCE(revoked_at,'') FROM onekey_placeholders ORDER BY created_at DESC`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p PlaceholderInfo
			if err := rows.Scan(&p.ID, &p.Hint, &p.KeyName, &p.Project, &p.CreatedAt, &p.ExpiresAt, &p.RevokedAt); err != nil {
				return err
			}
			p.Status = placeholderStatus(p.ExpiresAt, p.RevokedAt, now)
			if _, ok := live[p.ID]; ok {
				continue // listed from memory below
			}
			if p.Status == "active" {
				p.Status = "expired"
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, ErrInternal
	}
	alive := []PlaceholderInfo{}
	for _, v := range live {
		alive = append(alive, PlaceholderInfo{ID: v.id, Hint: v.hint, KeyName: v.key, Project: v.project, CreatedAt: v.created, ExpiresAt: v.expires.UTC().Format(time.RFC3339Nano), Status: "active"})
	}
	sort.Slice(alive, func(i, j int) bool { return alive[i].CreatedAt > alive[j].CreatedAt })
	return append(alive, out...), nil
}

func placeholderStatus(expires, revoked string, now time.Time) string {
	if revoked != "" {
		return "revoked"
	}
	if expires != "" {
		if t, err := time.Parse(time.RFC3339Nano, expires); err != nil || !now.Before(t) {
			return "expired"
		}
	}
	return "active"
}

// RevokePlaceholder revokes one placeholder by id.
func (s *Service) RevokePlaceholder(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.cancelInFlight()
	u, err := s.requireUnlocked()
	if err != nil {
		return err
	}
	// Memory is the authority: end it there first, whatever the rows say.
	ended := s.dropSessions(func(v liveKey) bool { return v.id == id })
	err = s.st.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE onekey_placeholders SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`, s.ts(), id)
		if err != nil {
			return err
		}
		if ended == 0 {
			return nil
		}
		return appendAuditTx(ctx, tx, u.app, s.now, "onekey.placeholder_revoked", map[string]any{"placeholder_id": id})
	})
	if err != nil {
		return ErrInternal
	}
	if ended == 0 {
		return ErrPlaceholderUnknown
	}
	return nil
}

// ---- gateway.Resolver ----

// Resolve implements gateway.Resolver. route is the first path segment of
// the proxied URL and must equal the placeholder's key name.
func (s *Service) Resolve(ctx context.Context, route, placeholder string) (*gateway.Grant, error) {
	if !IsPlaceholderShape(placeholder) {
		return nil, gateway.ErrUnknownPlaceholder
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	u := s.ukd
	if u == nil {
		return nil, gateway.ErrLocked
	}
	if rk := s.runFor(tokenDigest(placeholder)); rk != nil {
		return s.resolveRun(ctx, u, route, rk)
	}
	digest := tokenDigest(placeholder)
	s.rmu.Lock()
	live, ok := s.session[digest]
	s.rmu.Unlock()
	if !ok || !s.now().Before(live.expires) {
		return nil, s.deadPlaceholder(ctx, digest)
	}
	// Which key and project this is comes from memory, not the database.
	if !strings.EqualFold(route, live.key) {
		return nil, gateway.ErrWrongRoute
	}
	cancel := s.cancelChan()
	k, use, err := s.openKey(ctx, u, live.key, map[string]any{"project": live.project}, func() bool { return s.inSession(digest) })
	if err != nil {
		return nil, err
	}
	// Make sure this key is scrubbed from logs even after a restart.
	return &gateway.Grant{KeyName: live.key, Project: live.project, UpstreamHost: k.UpstreamHost, AuthStyle: k.AuthStyle, Secret: s.idle.while(registeringSecret{use}), Cancel: cancel}, nil
}

// deadPlaceholder picks the message for a virtual key that does not work.
func (s *Service) deadPlaceholder(ctx context.Context, digest string) error {
	var expires, revoked string
	err := s.st.WriteTx(ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT COALESCE(expires_at,''), COALESCE(revoked_at,'') FROM onekey_placeholders WHERE token_sha256 = ?`, digest).Scan(&expires, &revoked)
	})
	switch {
	case err != nil:
		return gateway.ErrUnknownPlaceholder
	case revoked != "":
		return gateway.ErrRevoked
	default:
		return gateway.ErrExpired
	}
}

func (s *Service) channelKey() []byte {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	return s.channel
}

var errStale = errors.New("placeholder or key changed during resolve")

// registeringSecret registers the key with the log-redaction registry the
// first time it is used in this process, then passes it through.
type registeringSecret struct{ gateway.SecretUse }

func (r registeringSecret) Use(fn func([]byte) error) error {
	return r.SecretUse.Use(func(b []byte) error {
		_ = redaction.RegisterSecretBytes(b)
		return fn(b)
	})
}

// Record implements gateway.Resolver: it appends a signed audit row with call
// metadata only. When locked (no signer), the record goes to the redacted log.
func (s *Service) Record(ctx context.Context, rec gateway.CallRecord) {
	details := map[string]any{
		"route": rec.Route, "key": rec.KeyName, "project": rec.Project, "outcome": rec.Outcome,
		"reason": rec.Reason, "status": rec.Status, "bytes_in": rec.BytesIn, "bytes_out": rec.BytesOut,
	}
	if rec.Host != "" {
		details["host"] = rec.Host
	}
	s.mu.RLock()
	u := s.ukd
	var err error
	if u != nil {
		err = s.st.WriteTx(ctx, func(tx *sql.Tx) error {
			return appendAuditTx(ctx, tx, u.app, s.now, "onekey.proxy_call", details)
		})
	}
	s.mu.RUnlock()
	if u == nil || err != nil {
		s.log.Info("proxy call (not in signed audit: locked or audit unavailable)",
			logx.String("route", rec.Route), logx.String("outcome", rec.Outcome), logx.String("reason", rec.Reason), logx.Int("status", int64(rec.Status)))
	}
}

// ---- audit ----

// AuditEntry is one audit row as shown to the user (metadata only).
type AuditEntry struct {
	Seq       uint64         `json:"seq"`
	Timestamp string         `json:"timestamp"`
	Event     string         `json:"event"`
	Details   map[string]any `json:"details"`
}

// Audit returns the most recent audit rows (newest first). Works while locked.
func (s *Service) Audit(ctx context.Context, limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	var out []AuditEntry
	err := s.st.WriteTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT seq, timestamp, event_type, details FROM audit_log ORDER BY seq DESC LIMIT ?`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e AuditEntry
			var d string
			if err := rows.Scan(&e.Seq, &e.Timestamp, &e.Event, &d); err != nil {
				return err
			}
			_ = json.Unmarshal([]byte(d), &e.Details)
			out = append(out, e)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, ErrInternal
	}
	if out == nil {
		out = []AuditEntry{}
	}
	return out, nil
}

// VerifyAudit verifies the audit hash chain and signatures (requires unlock).
func (s *Service) VerifyAudit(ctx context.Context) (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, err := s.requireUnlocked()
	if err != nil {
		return 0, err
	}
	v, err := audit.NewVerifier(u.cust)
	if err != nil {
		return 0, ErrInternal
	}
	rep, err := v.Verify(ctx, s.st)
	if err != nil {
		return 0, errors.New("audit log verification FAILED: the log may have been tampered with. Run: 1key doctor")
	}
	return rep.Rows, nil
}

// Status is a non-secret summary.
type Status struct {
	DataDir      string `json:"data_dir"`
	Locked       bool   `json:"locked"`
	Keys         int    `json:"keys"`
	Placeholders int    `json:"active_placeholders"`
	Runs         int    `json:"active_runs"`
	KEKLabel     string `json:"protection"`
}

// Status returns a summary. Works while locked.
func (s *Service) Status(ctx context.Context) (Status, error) {
	st := Status{DataDir: s.dir, Locked: s.Locked(), KEKLabel: keyprovider.ProtectionLevelPassphrase}
	err := s.st.WriteTx(ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT count(*) FROM onekey_keys`).Scan(&st.Keys)
	})
	if err != nil {
		return Status{}, ErrInternal
	}
	st.Placeholders = len(s.liveKeys())
	s.PruneRuns(ctx)
	st.Runs = len(s.runIDs())
	return st, nil
}

// revokeProjectPlaceholdersExcept revokes active placeholders for key+project
// other than keepID (used by UseProject after .env was written).
func (s *Service) revokeProjectPlaceholdersExcept(ctx context.Context, keyName, project, keepID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropSessions(func(v liveKey) bool {
		return strings.EqualFold(v.key, keyName) && v.project == project && v.id != keepID
	})
	return s.st.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE onekey_placeholders SET revoked_at = ? WHERE key_name = ? AND project = ? AND id <> ? AND revoked_at IS NULL`, s.ts(), keyName, project, keepID)
		return err
	})
}
