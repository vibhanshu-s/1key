package vault

// The state of the vault, its schema check and transaction helpers.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"1api.local/core/internal/keyprovider"
	"1api.local/core/internal/store"
)

// CoreOptions configures the vault crypto core. Now is an authoritative clock
// used for all persisted timestamps and must return a non-zero time; tests
// inject a deterministic clock.
type CoreOptions struct {
	Now func() time.Time
}

// Core is the vault crypto core: it owns schema operations and envelope
// encryption over an open store and an unlocked KEK provider. A Core is safe
// for concurrent use; datastore access is serialized by the store's single
// writer connection.
type Core struct {
	st           *store.Store
	keys         keyprovider.KEKProvider
	now          func() time.Time
	providerInfo keyprovider.ProviderInfo

	mu              sync.Mutex
	closed          bool
	unlockedVersion uint32

	// providerMu serializes every KEK-provider call (Unlock/WrapDEK/UnwrapDEK)
	// against Close. Close marks the core closed, then takes providerMu
	// exclusively before calling keys.Close, so no provider Close can race an
	// in-flight provider call. Lock order is providerMu -> mu; Close never holds
	// mu while waiting for providerMu.
	providerMu sync.Mutex
	closeMu    sync.Mutex
	closeDone  bool
	closeErr   error
}

// NewCore constructs a vault crypto core over an open store with schema v2.
// It probes the KEK provider and enforces the honest protection-label
// allowlist, then verifies that the vault schema tables and SQLite foreign-key
// enforcement are present. It does not unlock the provider (call Unlock).
func NewCore(ctx context.Context, st *store.Store, keys keyprovider.KEKProvider, opts CoreOptions) (*Core, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if st == nil || keys == nil {
		return nil, fmt.Errorf("%w: store and KEK provider are required", ErrInvalidInput)
	}
	if st.SchemaVersion() < 2 {
		return nil, fmt.Errorf("%w: schema version %d is older than vault schema v2", ErrVaultSchemaRequired, st.SchemaVersion())
	}
	info, err := keys.Probe(ctx)
	if err != nil {
		return nil, staticProviderError(err)
	}
	if err := keyprovider.ValidateProviderInfo(info); err != nil {
		return nil, staticProviderError(err)
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	c := &Core{st: st, keys: keys, now: now, providerInfo: info}
	if err := c.readTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		return c.verifySchemaTx(ctx, tx)
	}); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Core) verifySchemaTx(ctx context.Context, tx *sql.Tx) error {
	var foreignKeys int
	if err := tx.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&foreignKeys); err != nil {
		return staticStoreFailure()
	}
	if foreignKeys != 1 {
		return fmt.Errorf("%w: SQLite foreign key enforcement is not enabled", ErrVaultDegraded)
	}
	for _, table := range []string{
		"vault_kek_meta",
		"vault_providers",
		"vault_credentials",
		"vault_credential_versions",
		"vault_upstream_revocations",
	} {
		var count int
		if err := tx.QueryRowContext(ctx,
			"SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?", table).Scan(&count); err != nil {
			return staticStoreFailure()
		}
		if count != 1 {
			return fmt.Errorf("%w: required vault table is missing", ErrVaultSchemaRequired)
		}
	}
	rows, err := tx.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return staticStoreFailure()
	}
	defer func() { _ = rows.Close() }()
	if rows.Next() {
		return fmt.Errorf("%w: SQLite foreign_key_check reported violations", ErrVaultDegraded)
	}
	if err := rows.Err(); err != nil {
		return staticStoreFailure()
	}
	return nil
}

// ProviderInfo returns the validated non-secret provider description.
func (c *Core) ProviderInfo() keyprovider.ProviderInfo {
	if c == nil {
		return keyprovider.ProviderInfo{}
	}
	return c.providerInfo
}

// Unlock loads the vault_kek_meta row, validates its provider kind/label/
// algorithm/version against the selected provider and asks the provider to
// unlock the versioned KEK item. No KEK bytes reach the vault. Any mismatch
// fails closed with ErrKEKMismatch; provider failures map to static provider
// sentinels; missing metadata fails closed with ErrVaultNotInitialized.
func (c *Core) Unlock(ctx context.Context) (KEKMetadata, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := c.checkOpen(); err != nil {
		return KEKMetadata{}, err
	}
	var meta KEKMetadata
	if err := c.readTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		m, err := loadKEKMetaTx(ctx, tx)
		if err != nil {
			return err
		}
		meta = m
		return nil
	}); err != nil {
		return KEKMetadata{}, err
	}
	if err := c.validateKEKMeta(meta, false); err != nil {
		return KEKMetadata{}, err
	}
	info, err := c.providerUnlock(ctx, meta.KekVersion)
	if err != nil {
		return KEKMetadata{}, err
	}
	if err := keyprovider.ValidateKEKInfo(info); err != nil {
		return KEKMetadata{}, staticProviderError(err)
	}
	if info.Kind != meta.ProviderKind || info.ProtectionLevel != meta.ProtectionLevel ||
		info.KekVersion != meta.KekVersion || info.AlgorithmID != meta.AlgorithmID ||
		info.Kind != c.providerInfo.Kind || info.ProtectionLevel != c.providerInfo.ProtectionLevel ||
		info.AlgorithmID != c.providerInfo.AlgorithmID {
		return KEKMetadata{}, fmt.Errorf("%w: provider KEK metadata does not match vault metadata", ErrKEKMismatch)
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return KEKMetadata{}, fmt.Errorf("%w: vault closed during unlock", ErrVaultLocked)
	}
	c.unlockedVersion = meta.KekVersion
	c.mu.Unlock()
	return meta, nil
}

// Close closes the KEK provider (best-effort wipe of provider-owned KEK and
// passphrase buffers) and marks the core closed. It serializes against every
// in-flight provider call via providerMu: an in-flight Unlock/WrapDEK/UnwrapDEK
// completes (and then fails closed because the core is marked closed) before
// keys.Close runs. Subsequent operations fail closed with ErrVaultLocked.
// Close is idempotent; concurrent callers wait for the first close to finish.
func (c *Core) Close() error {
	if c == nil {
		return nil
	}
	c.closeMu.Lock()
	defer c.closeMu.Unlock()
	if c.closeDone {
		return c.closeErr
	}
	c.mu.Lock()
	c.closed = true
	c.unlockedVersion = 0
	c.mu.Unlock()
	var err error
	if c.keys != nil {
		c.providerMu.Lock()
		if perr := c.keys.Close(); perr != nil {
			err = staticProviderError(perr)
		}
		c.providerMu.Unlock()
	}
	c.closeErr = err
	c.closeDone = true
	return err
}

func (c *Core) isClosed() bool {
	if c == nil {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

// providerUnlock calls the KEK provider under providerMu, refusing after
// Close and failing closed if the core closes while the provider call is in
// flight.
func (c *Core) providerUnlock(ctx context.Context, kekVersion uint32) (keyprovider.KEKInfo, error) {
	if c == nil || c.keys == nil {
		return keyprovider.KEKInfo{}, fmt.Errorf("%w: provider is unavailable", ErrVaultLocked)
	}
	c.providerMu.Lock()
	defer c.providerMu.Unlock()
	if c.isClosed() {
		return keyprovider.KEKInfo{}, fmt.Errorf("%w: vault is closed", ErrVaultLocked)
	}
	info, err := c.keys.Unlock(ctx, kekVersion)
	if err != nil {
		return keyprovider.KEKInfo{}, staticProviderError(err)
	}
	if c.isClosed() {
		return keyprovider.KEKInfo{}, fmt.Errorf("%w: vault closed during provider unlock", ErrVaultLocked)
	}
	return info, nil
}

// providerWrapDEK calls provider.WrapDEK under providerMu and fails closed if
// the core closes while the call is in flight.
func (c *Core) providerWrapDEK(ctx context.Context, kekVersion uint32, dek, aad []byte) (keyprovider.WrappedKey, error) {
	if c == nil || c.keys == nil {
		return keyprovider.WrappedKey{}, fmt.Errorf("%w: provider is unavailable", ErrVaultLocked)
	}
	c.providerMu.Lock()
	defer c.providerMu.Unlock()
	if c.isClosed() {
		return keyprovider.WrappedKey{}, fmt.Errorf("%w: vault is closed", ErrVaultLocked)
	}
	wrapped, err := c.keys.WrapDEK(ctx, kekVersion, dek, aad)
	if err != nil {
		return keyprovider.WrappedKey{}, staticProviderError(err)
	}
	if c.isClosed() {
		return keyprovider.WrappedKey{}, fmt.Errorf("%w: vault closed during provider wrap", ErrVaultLocked)
	}
	return wrapped, nil
}

// providerUnwrapDEK calls provider.UnwrapDEK under providerMu. If the core
// closes while the call is in flight, any returned plaintext DEK is wiped and
// ErrVaultLocked is returned fail closed.
func (c *Core) providerUnwrapDEK(ctx context.Context, kekVersion uint32, wrapped keyprovider.WrappedKey, aad []byte) ([]byte, error) {
	if c == nil || c.keys == nil {
		return nil, fmt.Errorf("%w: provider is unavailable", ErrVaultLocked)
	}
	c.providerMu.Lock()
	defer c.providerMu.Unlock()
	if c.isClosed() {
		return nil, fmt.Errorf("%w: vault is closed", ErrVaultLocked)
	}
	dek, err := c.keys.UnwrapDEK(ctx, kekVersion, wrapped, aad)
	if err != nil {
		return nil, staticProviderError(err)
	}
	if c.isClosed() {
		wipeBytes(dek)
		return nil, fmt.Errorf("%w: vault closed during provider unwrap", ErrVaultLocked)
	}
	return dek, nil
}

func (c *Core) checkOpen() error {
	if c == nil {
		return fmt.Errorf("%w: vault core is nil", ErrVaultLocked)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return fmt.Errorf("%w: vault is closed", ErrVaultLocked)
	}
	return nil
}

func (c *Core) checkUnlocked() error {
	if c == nil {
		return fmt.Errorf("%w: vault core is nil", ErrVaultLocked)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.unlockedVersion == 0 {
		return fmt.Errorf("%w: vault is locked", ErrVaultLocked)
	}
	return nil
}

func (c *Core) unlockedKEKVersion() (uint32, error) {
	if c == nil {
		return 0, fmt.Errorf("%w: vault core is nil", ErrVaultLocked)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.unlockedVersion == 0 {
		return 0, fmt.Errorf("%w: vault is locked", ErrVaultLocked)
	}
	return c.unlockedVersion, nil
}

// currentTimestamp returns the authoritative clock time and its canonical UTC
// RFC3339Nano string. A zero clock value fails closed with ErrClockInvalid.
func (c *Core) currentTimestamp() (time.Time, string, error) {
	now := c.now()
	if now.IsZero() {
		return time.Time{}, "", fmt.Errorf("%w: clock returned zero time", ErrClockInvalid)
	}
	utc := now.UTC()
	return utc, utc.Format(time.RFC3339Nano), nil
}

// readTx runs a read query inside the store's single-writer transaction and
// preserves vault sentinel callback errors while mapping raw store/SQLite
// errors to a static fail-closed vault error.
func (c *Core) readTx(ctx context.Context, fn func(context.Context, *sql.Tx) error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if c == nil || c.st == nil {
		return fmt.Errorf("%w: store is unavailable", ErrVaultDegraded)
	}
	var fnErr error
	txErr := c.st.WriteTx(ctx, func(tx *sql.Tx) error {
		if err := fn(ctx, tx); err != nil {
			fnErr = err
			return err
		}
		return nil
	})
	if fnErr != nil {
		return fnErr
	}
	if txErr != nil {
		return staticStoreFailure()
	}
	return nil
}

// runWriteTxWithHook opens one write transaction, runs fn, then runs the
// caller-supplied audit hook in the same transaction, and commits. The hook
// is required (nil fails closed as ErrVaultAuditUnavailable); a hook error
// rolls back the whole transaction and maps to a static audit error. fn errors
// are preserved as-is.
func (c *Core) runWriteTxWithHook(ctx context.Context, hook TxHook, requireUnlocked bool, fn func(context.Context, *sql.Tx) error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if hook == nil {
		return fmt.Errorf("%w: audit hook is required", ErrVaultAuditUnavailable)
	}
	if requireUnlocked {
		if err := c.checkUnlocked(); err != nil {
			return err
		}
	} else if err := c.checkOpen(); err != nil {
		return err
	}
	var fnErr error
	var hookErr error
	txErr := c.st.WriteTx(ctx, func(tx *sql.Tx) error {
		if err := fn(ctx, tx); err != nil {
			fnErr = err
			return err
		}
		if err := hook(ctx, tx); err != nil {
			hookErr = err
			return err
		}
		return nil
	})
	if fnErr != nil {
		return fnErr
	}
	if hookErr != nil {
		return mapAuditHookError(hookErr)
	}
	if txErr != nil {
		return staticStoreFailure()
	}
	return nil
}

// loadKEKMetaTx loads the single vault_kek_meta row. Missing row fails closed
// as ErrVaultNotInitialized.
func loadKEKMetaTx(ctx context.Context, tx *sql.Tx) (KEKMetadata, error) {
	var meta KEKMetadata
	var kekVersion int64
	var kind string
	err := tx.QueryRowContext(ctx,
		`SELECT kek_version, provider_kind, protection_level, algorithm_id, created_at, updated_at
		 FROM vault_kek_meta WHERE id = 1`).Scan(
		&kekVersion, &kind, &meta.ProtectionLevel, &meta.AlgorithmID, &meta.CreatedAt, &meta.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return KEKMetadata{}, fmt.Errorf("%w: vault_kek_meta row is missing", ErrVaultNotInitialized)
	}
	if err != nil {
		return KEKMetadata{}, staticStoreFailure()
	}
	if kekVersion < 1 || kekVersion > math.MaxUint32 {
		return KEKMetadata{}, fmt.Errorf("%w: stored kek version is invalid", ErrKEKMismatch)
	}
	meta.KekVersion = uint32(kekVersion)
	meta.ProviderKind = keyprovider.ProviderKind(kind)
	return meta, nil
}

// validateKEKMeta checks the vault_kek_meta row against the closed honest
// label allowlist and the selected provider; when requireUnlocked is true it
// also requires the unlocked KEK version to match.
func (c *Core) validateKEKMeta(meta KEKMetadata, requireUnlocked bool) error {
	if meta.KekVersion == 0 {
		return fmt.Errorf("%w: kek version is invalid", ErrKEKMismatch)
	}
	if err := keyprovider.ValidateKEKInfo(keyprovider.KEKInfo{
		Kind:            meta.ProviderKind,
		ProtectionLevel: meta.ProtectionLevel,
		KekVersion:      meta.KekVersion,
		AlgorithmID:     meta.AlgorithmID,
	}); err != nil {
		return fmt.Errorf("%w: vault_kek_meta metadata is invalid", ErrKEKMismatch)
	}
	if meta.ProviderKind != c.providerInfo.Kind ||
		meta.ProtectionLevel != c.providerInfo.ProtectionLevel ||
		meta.AlgorithmID != c.providerInfo.AlgorithmID ||
		meta.AlgorithmID != AlgorithmAES256GCM {
		return fmt.Errorf("%w: vault_kek_meta does not match selected provider", ErrKEKMismatch)
	}
	if requireUnlocked {
		unlocked, err := c.unlockedKEKVersion()
		if err != nil {
			return err
		}
		if meta.KekVersion != unlocked {
			return fmt.Errorf("%w: vault_kek_meta kek version does not match unlocked KEK", ErrKEKMismatch)
		}
	}
	return nil
}

func (c *Core) requireKEKForWriteTx(ctx context.Context, tx *sql.Tx) (KEKMetadata, error) {
	meta, err := loadKEKMetaTx(ctx, tx)
	if err != nil {
		return KEKMetadata{}, err
	}
	if err := c.validateKEKMeta(meta, true); err != nil {
		return KEKMetadata{}, err
	}
	return meta, nil
}

type providerRow struct {
	ProviderRecord
	MetadataDigest string
	CreatedAt      string
	UpdatedAt      string
}

func loadProviderRowTx(ctx context.Context, tx *sql.Tx, providerID string) (providerRow, bool, error) {
	var row providerRow
	err := tx.QueryRowContext(ctx,
		`SELECT provider_id, provider_name, adapter_id, base_url, auth_scheme, metadata_json,
		        metadata_digest, created_at, updated_at
		 FROM vault_providers WHERE provider_id = ?`, providerID).Scan(
		&row.ProviderID, &row.ProviderName, &row.AdapterID, &row.BaseURL, &row.AuthScheme,
		&row.MetadataJSON, &row.MetadataDigest, &row.CreatedAt, &row.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return providerRow{}, false, nil
	}
	if err != nil {
		return providerRow{}, false, staticStoreFailure()
	}
	return row, true, nil
}

type credentialRow struct {
	CredentialID  string
	ProviderID    string
	Label         string
	Status        string
	ActiveVersion sql.NullInt64
	CreatedAt     string
	UpdatedAt     string
}

func loadCredentialRowTx(ctx context.Context, tx *sql.Tx, credentialID string) (credentialRow, bool, error) {
	var row credentialRow
	err := tx.QueryRowContext(ctx,
		`SELECT credential_id, provider_id, label, status, active_version, created_at, updated_at
		 FROM vault_credentials WHERE credential_id = ?`, credentialID).Scan(
		&row.CredentialID, &row.ProviderID, &row.Label, &row.Status,
		&row.ActiveVersion, &row.CreatedAt, &row.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return credentialRow{}, false, nil
	}
	if err != nil {
		return credentialRow{}, false, staticStoreFailure()
	}
	return row, true, nil
}

type versionRow struct {
	CredentialID           string
	Version                uint32
	Status                 string
	ProviderID             string
	ProviderName           string
	AdapterID              string
	AuthScheme             string
	ProviderMetadataDigest string
	SecretAlgorithmID      string
	SecretNonce            []byte
	Ciphertext             []byte
	CiphertextSHA256       []byte
	DEKWrapAlgorithmID     string
	KEKVersion             uint32
	DEKWrapNonce           []byte
	WrappedDEK             []byte
	CreatedAt              string
	ActivatedAt            sql.NullString
	RetiredAt              sql.NullString
	RevokedAt              sql.NullString
	PurgedAt               sql.NullString
}

func scanVersionRow(scan func(dest ...any) error) (versionRow, error) {
	var row versionRow
	var version, kekVersion int64
	if err := scan(
		&row.CredentialID, &version, &row.Status, &row.ProviderID, &row.ProviderName,
		&row.AdapterID, &row.AuthScheme, &row.ProviderMetadataDigest,
		&row.SecretAlgorithmID, &row.SecretNonce, &row.Ciphertext, &row.CiphertextSHA256,
		&row.DEKWrapAlgorithmID, &kekVersion, &row.DEKWrapNonce, &row.WrappedDEK,
		&row.CreatedAt, &row.ActivatedAt, &row.RetiredAt, &row.RevokedAt, &row.PurgedAt,
	); err != nil {
		return versionRow{}, err
	}
	if version < 1 || version > math.MaxUint32 || kekVersion < 1 || kekVersion > math.MaxUint32 {
		return versionRow{}, fmt.Errorf("%w: stored version value is invalid", ErrVaultDegraded)
	}
	row.Version = uint32(version)
	row.KEKVersion = uint32(kekVersion)
	return row, nil
}

const versionSelectColumns = `credential_id, version, status, provider_id, provider_name, adapter_id,
	auth_scheme, provider_metadata_digest, secret_algorithm_id, secret_nonce, ciphertext,
	ciphertext_sha256, dek_wrap_algorithm_id, kek_version, dek_wrap_nonce, wrapped_dek,
	created_at, activated_at, retired_at, revoked_at, purged_at`

func loadVersionRowTx(ctx context.Context, tx *sql.Tx, credentialID string, version uint32) (versionRow, bool, error) {
	row, err := scanVersionRow(tx.QueryRowContext(ctx,
		`SELECT `+versionSelectColumns+` FROM vault_credential_versions
		 WHERE credential_id = ? AND version = ?`, credentialID, int64(version)).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return versionRow{}, false, nil
	}
	if err != nil {
		if errors.Is(err, ErrVaultDegraded) {
			return versionRow{}, false, err
		}
		return versionRow{}, false, staticStoreFailure()
	}
	return row, true, nil
}

func nullableStringPtr(v sql.NullString) *string {
	if !v.Valid {
		return nil
	}
	s := v.String
	return &s
}

func (r versionRow) metadata() VersionMetadata {
	return VersionMetadata{
		CredentialID:           r.CredentialID,
		Version:                r.Version,
		Status:                 r.Status,
		ProviderID:             r.ProviderID,
		ProviderName:           r.ProviderName,
		AdapterID:              r.AdapterID,
		AuthScheme:             r.AuthScheme,
		ProviderMetadataDigest: r.ProviderMetadataDigest,
		SecretAlgorithmID:      r.SecretAlgorithmID,
		DEKWrapAlgorithmID:     r.DEKWrapAlgorithmID,
		KEKVersion:             r.KEKVersion,
		CreatedAt:              r.CreatedAt,
		ActivatedAt:            nullableStringPtr(r.ActivatedAt),
		RetiredAt:              nullableStringPtr(r.RetiredAt),
		RevokedAt:              nullableStringPtr(r.RevokedAt),
		PurgedAt:               nullableStringPtr(r.PurgedAt),
	}
}
