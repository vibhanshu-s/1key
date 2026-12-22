package vault

// Changes to the vault. Each takes a hook that writes the audit row in the
// same transaction: without the row there is no change.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"math"

	"1api.local/core/internal/keyprovider"
)

// InitializeKEKMetaTx inserts the single vault_kek_meta row for kek_version 1
// (or a caller-validated version) after the provider created the KEK item. It
// fails closed if a row already exists (ErrVaultAlreadyInitialized) and
// validates the honest provider label/kind/algorithm against the selected
// provider.
func (c *Core) InitializeKEKMetaTx(ctx context.Context, tx *sql.Tx, info keyprovider.KEKInfo) (KEKMetadata, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if tx == nil {
		return KEKMetadata{}, fmt.Errorf("%w: nil transaction", ErrInvalidInput)
	}
	if err := keyprovider.ValidateKEKInfo(info); err != nil {
		return KEKMetadata{}, staticProviderError(err)
	}
	if info.Kind != c.providerInfo.Kind || info.ProtectionLevel != c.providerInfo.ProtectionLevel ||
		info.AlgorithmID != c.providerInfo.AlgorithmID || info.AlgorithmID != AlgorithmAES256GCM {
		return KEKMetadata{}, fmt.Errorf("%w: KEK info does not match selected provider", ErrKEKMismatch)
	}
	var existing int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM vault_kek_meta`).Scan(&existing); err != nil {
		return KEKMetadata{}, staticStoreFailure()
	}
	if existing != 0 {
		return KEKMetadata{}, fmt.Errorf("%w: vault_kek_meta already exists", ErrVaultAlreadyInitialized)
	}
	_, ts, err := c.currentTimestamp()
	if err != nil {
		return KEKMetadata{}, err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO vault_kek_meta(id, kek_version, provider_kind, protection_level, algorithm_id, created_at, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?, ?)`,
		int64(info.KekVersion), string(info.Kind), info.ProtectionLevel, info.AlgorithmID, ts, ts); err != nil {
		return KEKMetadata{}, staticStoreFailure()
	}
	return KEKMetadata{
		KekVersion:      info.KekVersion,
		ProviderKind:    info.Kind,
		ProtectionLevel: info.ProtectionLevel,
		AlgorithmID:     info.AlgorithmID,
		CreatedAt:       ts,
		UpdatedAt:       ts,
	}, nil
}

// InitializeKEKMeta is the audit-hook wrapper around InitializeKEKMetaTx. A
// nil hook fails closed; a hook error rolls the insert back.
func (c *Core) InitializeKEKMeta(ctx context.Context, info keyprovider.KEKInfo, hook TxHook) (KEKMetadata, error) {
	if err := keyprovider.ValidateKEKInfo(info); err != nil {
		return KEKMetadata{}, staticProviderError(err)
	}
	var out KEKMetadata
	err := c.runWriteTxWithHook(ctx, hook, false, func(ctx context.Context, tx *sql.Tx) error {
		var e error
		out, e = c.InitializeKEKMetaTx(ctx, tx, info)
		return e
	})
	if err != nil {
		return KEKMetadata{}, err
	}
	return out, nil
}

// PutProviderTx inserts or updates a non-secret upstream provider row,
// canonicalizing metadata_json and computing metadata_digest. Provider
// metadata changes change the digest; existing credential versions keep their
// original snapshot and fail closed at decrypt-for-use until rotated.
func (c *Core) PutProviderTx(ctx context.Context, tx *sql.Tx, rec ProviderRecord) (Provider, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if tx == nil {
		return Provider{}, fmt.Errorf("%w: nil transaction", ErrInvalidInput)
	}
	validated, digest, err := validateProviderRecord(rec)
	if err != nil {
		return Provider{}, err
	}
	return c.putProviderValidatedTx(ctx, tx, validated, digest)
}

// putProviderValidatedTx performs the provider insert/update from a record
// that has already been validated and canonicalized once by the caller.
func (c *Core) putProviderValidatedTx(ctx context.Context, tx *sql.Tx, validated ProviderRecord, digest string) (Provider, error) {
	_, ts, err := c.currentTimestamp()
	if err != nil {
		return Provider{}, err
	}
	var createdAt string
	qerr := tx.QueryRowContext(ctx, `SELECT created_at FROM vault_providers WHERE provider_id = ?`, validated.ProviderID).Scan(&createdAt)
	switch {
	case errors.Is(qerr, sql.ErrNoRows):
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO vault_providers(provider_id, provider_name, adapter_id, base_url, auth_scheme,
				metadata_json, metadata_digest, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			validated.ProviderID, validated.ProviderName, validated.AdapterID, validated.BaseURL,
			validated.AuthScheme, validated.MetadataJSON, digest, ts, ts); err != nil {
			return Provider{}, staticStoreFailure()
		}
		createdAt = ts
	case qerr != nil:
		return Provider{}, staticStoreFailure()
	default:
		if _, err := tx.ExecContext(ctx,
			`UPDATE vault_providers SET provider_name = ?, adapter_id = ?, base_url = ?, auth_scheme = ?,
				metadata_json = ?, metadata_digest = ?, updated_at = ? WHERE provider_id = ?`,
			validated.ProviderName, validated.AdapterID, validated.BaseURL, validated.AuthScheme,
			validated.MetadataJSON, digest, ts, validated.ProviderID); err != nil {
			return Provider{}, staticStoreFailure()
		}
	}
	return Provider{
		ProviderRecord: validated,
		MetadataDigest: digest,
		CreatedAt:      createdAt,
		UpdatedAt:      ts,
	}, nil
}

// PutProvider is the audit-hook wrapper around PutProviderTx. It validates
// the record exactly once before opening the transaction / invoking the hook,
// then uses the already-validated canonical record inside the transaction.
func (c *Core) PutProvider(ctx context.Context, rec ProviderRecord, hook TxHook) (Provider, error) {
	validated, digest, err := validateProviderRecord(rec)
	if err != nil {
		return Provider{}, err
	}
	var out Provider
	err = c.runWriteTxWithHook(ctx, hook, true, func(ctx context.Context, tx *sql.Tx) error {
		var e error
		out, e = c.putProviderValidatedTx(ctx, tx, validated, digest)
		return e
	})
	if err != nil {
		return Provider{}, err
	}
	return out, nil
}

func verifyProviderRowDigest(row providerRow) error {
	if !isLowerHex64(row.MetadataDigest) {
		return fmt.Errorf("%w: stored provider metadata digest is malformed", ErrProviderMetadataMismatch)
	}
	canonical, err := CanonicalProviderMetadataJSON(row.MetadataJSON)
	if err != nil || canonical != row.MetadataJSON {
		return fmt.Errorf("%w: stored provider metadata JSON is not canonical", ErrProviderMetadataMismatch)
	}
	digest, err := ComputeProviderMetadataDigest(row.ProviderName, row.AdapterID, row.BaseURL, row.AuthScheme, canonical)
	if err != nil || digest != row.MetadataDigest {
		return fmt.Errorf("%w: stored provider metadata digest mismatch", ErrProviderMetadataMismatch)
	}
	return nil
}

type sealedSecret struct {
	secretNonce   [SecretNonceSize]byte
	ciphertext    []byte
	ciphertextSHA [32]byte
	wrapped       keyprovider.WrappedKey
	kekVersion    uint32
}

// sealCredentialVersion generates a fresh DEK, encrypts secret with the
// canonical secret AAD, wraps the DEK through the KEK provider with the
// canonical DEK-wrap AAD (including kek_version), and wipes the DEK best
// effort before returning.
func (c *Core) sealCredentialVersion(ctx context.Context, credentialID string, version uint32, provider providerRow, kekVersion uint32, secret []byte) (sealedSecret, error) {
	var out sealedSecret
	if version == 0 || kekVersion == 0 {
		return out, fmt.Errorf("%w: version must be >= 1", ErrInvalidInput)
	}
	dek, err := generateDEK()
	if err != nil {
		return out, err
	}
	defer wipeBytes(dek)

	secretAAD, err := SecretAAD(SecretAADFields{
		CredentialID:           credentialID,
		ProviderID:             provider.ProviderID,
		ProviderName:           provider.ProviderName,
		AdapterID:              provider.AdapterID,
		AuthScheme:             provider.AuthScheme,
		ProviderMetadataDigest: provider.MetadataDigest,
		CredentialVersion:      version,
		AlgorithmID:            AlgorithmAES256GCM,
	})
	if err != nil {
		return out, err
	}
	nonce, ciphertext, err := sealSecretWithRand(dek, secret, secretAAD, rand.Reader)
	if err != nil {
		return out, err
	}
	wrapAAD, err := DEKWrapAAD(DEKWrapAADFields{
		CredentialID:      credentialID,
		ProviderID:        provider.ProviderID,
		CredentialVersion: version,
		KekVersion:        kekVersion,
		AlgorithmID:       AlgorithmAES256GCM,
	})
	if err != nil {
		wipeBytes(ciphertext)
		return out, err
	}
	wrapped, err := c.providerWrapDEK(ctx, kekVersion, dek, wrapAAD)
	if err != nil {
		wipeBytes(ciphertext)
		return out, err
	}
	if err := keyprovider.ValidateWrappedKey(wrapped); err != nil {
		wipeBytes(ciphertext)
		return out, staticProviderError(err)
	}
	wrappedCopy := keyprovider.WrappedKey{
		AlgorithmID: wrapped.AlgorithmID,
		Nonce:       wrapped.Nonce,
		Ciphertext:  append([]byte(nil), wrapped.Ciphertext...),
	}
	out = sealedSecret{
		secretNonce:   nonce,
		ciphertext:    ciphertext,
		ciphertextSHA: ciphertextSHA256(ciphertext),
		wrapped:       wrappedCopy,
		kekVersion:    kekVersion,
	}
	return out, nil
}

// ImportCredentialTx performs import inside the caller's transaction:
// resolves the provider row and snapshot digest, generates a credential id and
// fresh DEK, AES-256-GCM-seals the secret with the canonical secret AAD
// (excluding kek_version), wraps the DEK under the active KEK version with the
// DEK-wrap AAD (including kek_version), inserts the credential (active_version
// NULL), inserts version 1 active and sets active_version=1 in the trigger-
// compatible order.
func (c *Core) ImportCredentialTx(ctx context.Context, tx *sql.Tx, req ImportRequest) (CredentialMetadata, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if tx == nil {
		return CredentialMetadata{}, fmt.Errorf("%w: nil transaction", ErrInvalidInput)
	}
	if err := validateImportRequest(req); err != nil {
		return CredentialMetadata{}, err
	}
	meta, err := c.requireKEKForWriteTx(ctx, tx)
	if err != nil {
		return CredentialMetadata{}, err
	}
	provider, found, err := loadProviderRowTx(ctx, tx, req.ProviderID)
	if err != nil {
		return CredentialMetadata{}, err
	}
	if !found {
		return CredentialMetadata{}, fmt.Errorf("%w: provider row not found", ErrInvalidInput)
	}
	if err := verifyProviderRowDigest(provider); err != nil {
		return CredentialMetadata{}, err
	}
	if req.Expected != nil && !sealedFor(*req.Expected, provider.ProviderID, provider.ProviderName, provider.AdapterID, provider.AuthScheme, provider.MetadataDigest) {
		return CredentialMetadata{}, fmt.Errorf("%w: provider row is not the expected one", ErrProviderMetadataMismatch)
	}
	_, ts, err := c.currentTimestamp()
	if err != nil {
		return CredentialMetadata{}, err
	}
	credentialID, err := generateUniqueCredentialIDTx(ctx, tx)
	if err != nil {
		return CredentialMetadata{}, err
	}
	sealed, err := c.sealCredentialVersion(ctx, credentialID, 1, provider, meta.KekVersion, req.Secret)
	if err != nil {
		return CredentialMetadata{}, err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO vault_credentials(credential_id, provider_id, label, status, active_version, created_at, updated_at)
		 VALUES (?, ?, ?, ?, NULL, ?, ?)`,
		credentialID, provider.ProviderID, req.Label, CredentialStatusActive, ts, ts); err != nil {
		return CredentialMetadata{}, staticStoreFailure()
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO vault_credential_versions(credential_id, version, status, provider_id, provider_name,
			adapter_id, auth_scheme, provider_metadata_digest, secret_algorithm_id, secret_nonce, ciphertext,
			ciphertext_sha256, dek_wrap_algorithm_id, kek_version, dek_wrap_nonce, wrapped_dek,
			created_at, activated_at)
		 VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		credentialID, VersionStatusActive, provider.ProviderID, provider.ProviderName,
		provider.AdapterID, provider.AuthScheme, provider.MetadataDigest, AlgorithmAES256GCM,
		sealed.secretNonce[:], sealed.ciphertext, sealed.ciphertextSHA[:], sealed.wrapped.AlgorithmID,
		int64(sealed.kekVersion), sealed.wrapped.Nonce[:], sealed.wrapped.Ciphertext, ts, ts); err != nil {
		return CredentialMetadata{}, staticStoreFailure()
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE vault_credentials SET active_version = 1, updated_at = ? WHERE credential_id = ?`,
		ts, credentialID); err != nil {
		return CredentialMetadata{}, staticStoreFailure()
	}
	return loadCredentialMetadataTx(ctx, tx, credentialID)
}

// ImportCredential is the audit-hook wrapper around ImportCredentialTx. The
// caller must register the secret with internal/redaction before
// calling this method (fail closed at intake).
func (c *Core) ImportCredential(ctx context.Context, req ImportRequest, hook TxHook) (CredentialMetadata, error) {
	if err := validateImportRequest(req); err != nil {
		return CredentialMetadata{}, err
	}
	var out CredentialMetadata
	err := c.runWriteTxWithHook(ctx, hook, true, func(ctx context.Context, tx *sql.Tx) error {
		var e error
		out, e = c.ImportCredentialTx(ctx, tx, req)
		return e
	})
	if err != nil {
		return CredentialMetadata{}, err
	}
	return out, nil
}

func generateUniqueCredentialIDTx(ctx context.Context, tx *sql.Tx) (string, error) {
	for attempt := 0; attempt < 4; attempt++ {
		id, err := generateCredentialID()
		if err != nil {
			return "", err
		}
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM vault_credentials WHERE credential_id = ?`, id).Scan(&count); err != nil {
			return "", staticStoreFailure()
		}
		if count == 0 {
			return id, nil
		}
	}
	return "", fmt.Errorf("%w: credential id generation collided", ErrCryptoFailed)
}

// RotateCredentialTx atomically rotates an active credential to version
// active+1 inside the caller's transaction. It retains the old encrypted
// version (status retired) and switches active_version in the pinned trigger
// order: insert new pending version; credential active_version=NULL; old
// active->retired; new pending->active; credential active_version=new. A new
// secret uses a fresh random DEK and the current KEK version/provider
// snapshot.
func (c *Core) RotateCredentialTx(ctx context.Context, tx *sql.Tx, req RotateRequest) (CredentialMetadata, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if tx == nil {
		return CredentialMetadata{}, fmt.Errorf("%w: nil transaction", ErrInvalidInput)
	}
	if err := validateRotateRequest(req); err != nil {
		return CredentialMetadata{}, err
	}
	meta, err := c.requireKEKForWriteTx(ctx, tx)
	if err != nil {
		return CredentialMetadata{}, err
	}
	cred, found, err := loadCredentialRowTx(ctx, tx, req.CredentialID)
	if err != nil {
		return CredentialMetadata{}, err
	}
	if !found {
		return CredentialMetadata{}, fmt.Errorf("%w: credential does not exist", ErrCredentialNotFound)
	}
	if err := credentialUsabilityError(cred.Status); err != nil {
		return CredentialMetadata{}, err
	}
	if err := ValidateCredentialTransition(cred.Status, CredentialStatusActive); err != nil {
		return CredentialMetadata{}, err
	}
	if !cred.ActiveVersion.Valid || cred.ActiveVersion.Int64 < 1 || cred.ActiveVersion.Int64 > math.MaxUint32 {
		return CredentialMetadata{}, fmt.Errorf("%w: credential has no active version", ErrVersionNotActive)
	}
	oldVersion := uint32(cred.ActiveVersion.Int64)
	oldRow, found, err := loadVersionRowTx(ctx, tx, cred.CredentialID, oldVersion)
	if err != nil {
		return CredentialMetadata{}, err
	}
	if !found || oldRow.Status != VersionStatusActive {
		return CredentialMetadata{}, fmt.Errorf("%w: active version row is not active", ErrVersionNotActive)
	}
	if err := ValidateVersionTransition(VersionStatusActive, VersionStatusRetired); err != nil {
		return CredentialMetadata{}, err
	}
	if err := ValidateVersionTransition(VersionStatusPending, VersionStatusActive); err != nil {
		return CredentialMetadata{}, err
	}
	provider, found, err := loadProviderRowTx(ctx, tx, cred.ProviderID)
	if err != nil {
		return CredentialMetadata{}, err
	}
	if !found {
		return CredentialMetadata{}, fmt.Errorf("%w: provider row not found", ErrProviderMetadataMismatch)
	}
	if err := verifyProviderRowDigest(provider); err != nil {
		return CredentialMetadata{}, err
	}
	if req.Expected != nil && !sealedFor(*req.Expected, provider.ProviderID, provider.ProviderName, provider.AdapterID, provider.AuthScheme, provider.MetadataDigest) {
		return CredentialMetadata{}, fmt.Errorf("%w: provider row is not the expected one", ErrProviderMetadataMismatch)
	}
	if oldVersion == math.MaxUint32 {
		return CredentialMetadata{}, fmt.Errorf("%w: credential version overflow", ErrStateTransitionInvalid)
	}
	newVersion := oldVersion + 1
	var existing int
	if err := tx.QueryRowContext(ctx,
		`SELECT count(*) FROM vault_credential_versions WHERE credential_id = ? AND version = ?`,
		cred.CredentialID, int64(newVersion)).Scan(&existing); err != nil {
		return CredentialMetadata{}, staticStoreFailure()
	}
	if existing != 0 {
		return CredentialMetadata{}, fmt.Errorf("%w: next credential version already exists", ErrStateTransitionInvalid)
	}
	_, ts, err := c.currentTimestamp()
	if err != nil {
		return CredentialMetadata{}, err
	}
	sealed, err := c.sealCredentialVersion(ctx, cred.CredentialID, newVersion, provider, meta.KekVersion, req.NewSecret)
	if err != nil {
		return CredentialMetadata{}, err
	}

	// Pinned rotation order:
	// 1. insert new version pending
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO vault_credential_versions(credential_id, version, status, provider_id, provider_name,
			adapter_id, auth_scheme, provider_metadata_digest, secret_algorithm_id, secret_nonce, ciphertext,
			ciphertext_sha256, dek_wrap_algorithm_id, kek_version, dek_wrap_nonce, wrapped_dek, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		cred.CredentialID, int64(newVersion), VersionStatusPending, provider.ProviderID,
		provider.ProviderName, provider.AdapterID, provider.AuthScheme, provider.MetadataDigest,
		AlgorithmAES256GCM, sealed.secretNonce[:], sealed.ciphertext, sealed.ciphertextSHA[:],
		sealed.wrapped.AlgorithmID, int64(sealed.kekVersion), sealed.wrapped.Nonce[:],
		sealed.wrapped.Ciphertext, ts); err != nil {
		return CredentialMetadata{}, staticStoreFailure()
	}
	// 2. credential active_version = NULL
	res, err := tx.ExecContext(ctx,
		`UPDATE vault_credentials SET active_version = NULL, updated_at = ? WHERE credential_id = ? AND active_version = ?`,
		ts, cred.CredentialID, int64(oldVersion))
	if err != nil {
		return CredentialMetadata{}, staticStoreFailure()
	}
	if n, rerr := res.RowsAffected(); rerr != nil || n != 1 {
		return CredentialMetadata{}, staticStoreFailure()
	}
	// 3. old active -> retired (retained encrypted, retired_at set)
	res, err = tx.ExecContext(ctx,
		`UPDATE vault_credential_versions SET status = ?, retired_at = ?
		 WHERE credential_id = ? AND version = ? AND status = ?`,
		VersionStatusRetired, ts, cred.CredentialID, int64(oldVersion), VersionStatusActive)
	if err != nil {
		return CredentialMetadata{}, staticStoreFailure()
	}
	if n, rerr := res.RowsAffected(); rerr != nil || n != 1 {
		return CredentialMetadata{}, staticStoreFailure()
	}
	// 4. new pending -> active
	res, err = tx.ExecContext(ctx,
		`UPDATE vault_credential_versions SET status = ?, activated_at = ?
		 WHERE credential_id = ? AND version = ? AND status = ?`,
		VersionStatusActive, ts, cred.CredentialID, int64(newVersion), VersionStatusPending)
	if err != nil {
		return CredentialMetadata{}, staticStoreFailure()
	}
	if n, rerr := res.RowsAffected(); rerr != nil || n != 1 {
		return CredentialMetadata{}, staticStoreFailure()
	}
	// 5. credential active_version = new
	res, err = tx.ExecContext(ctx,
		`UPDATE vault_credentials SET active_version = ?, updated_at = ? WHERE credential_id = ? AND status = ?`,
		int64(newVersion), ts, cred.CredentialID, CredentialStatusActive)
	if err != nil {
		return CredentialMetadata{}, staticStoreFailure()
	}
	if n, rerr := res.RowsAffected(); rerr != nil || n != 1 {
		return CredentialMetadata{}, staticStoreFailure()
	}
	return loadCredentialMetadataTx(ctx, tx, cred.CredentialID)
}

// RotateCredential is the audit-hook wrapper around RotateCredentialTx.
func (c *Core) RotateCredential(ctx context.Context, req RotateRequest, hook TxHook) (CredentialMetadata, error) {
	if err := validateRotateRequest(req); err != nil {
		return CredentialMetadata{}, err
	}
	var out CredentialMetadata
	err := c.runWriteTxWithHook(ctx, hook, true, func(ctx context.Context, tx *sql.Tx) error {
		var e error
		out, e = c.RotateCredentialTx(ctx, tx, req)
		return e
	})
	if err != nil {
		return CredentialMetadata{}, err
	}
	return out, nil
}

// RevokeLocalTx marks a credential and all its non-purged versions
// revoked_local immediately, clearing active_version while retaining
// ciphertext/wrapped DEKs for evidence. It fails
// closed for already revoked/purged credentials with no mutation.
func (c *Core) RevokeLocalTx(ctx context.Context, tx *sql.Tx, req RevokeLocalRequest) (CredentialMetadata, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if tx == nil {
		return CredentialMetadata{}, fmt.Errorf("%w: nil transaction", ErrInvalidInput)
	}
	if err := validateRevokeLocalRequest(req); err != nil {
		return CredentialMetadata{}, err
	}
	if _, err := c.requireKEKForWriteTx(ctx, tx); err != nil {
		return CredentialMetadata{}, err
	}
	cred, found, err := loadCredentialRowTx(ctx, tx, req.CredentialID)
	if err != nil {
		return CredentialMetadata{}, err
	}
	if !found {
		return CredentialMetadata{}, fmt.Errorf("%w: credential does not exist", ErrCredentialNotFound)
	}
	if err := ValidateCredentialTransition(cred.Status, CredentialStatusRevokedLocal); err != nil {
		return CredentialMetadata{}, err
	}
	_, ts, err := c.currentTimestamp()
	if err != nil {
		return CredentialMetadata{}, err
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE vault_credentials SET status = ?, active_version = NULL, updated_at = ? WHERE credential_id = ?`,
		CredentialStatusRevokedLocal, ts, cred.CredentialID)
	if err != nil {
		return CredentialMetadata{}, staticStoreFailure()
	}
	if n, rerr := res.RowsAffected(); rerr != nil || n != 1 {
		return CredentialMetadata{}, staticStoreFailure()
	}
	res, err = tx.ExecContext(ctx,
		`UPDATE vault_credential_versions
		 SET status = ?, revoked_at = COALESCE(revoked_at, ?)
		 WHERE credential_id = ? AND status <> ?`,
		VersionStatusRevokedLocal, ts, cred.CredentialID, VersionStatusPurged)
	if err != nil {
		return CredentialMetadata{}, staticStoreFailure()
	}
	n, rerr := res.RowsAffected()
	if rerr != nil {
		return CredentialMetadata{}, staticStoreFailure()
	}
	if n == 0 {
		return CredentialMetadata{}, fmt.Errorf("%w: credential has no revocable version", ErrStateTransitionInvalid)
	}
	return loadCredentialMetadataTx(ctx, tx, cred.CredentialID)
}

// RevokeLocal is the audit-hook wrapper around RevokeLocalTx.
func (c *Core) RevokeLocal(ctx context.Context, req RevokeLocalRequest, hook TxHook) (CredentialMetadata, error) {
	if err := validateRevokeLocalRequest(req); err != nil {
		return CredentialMetadata{}, err
	}
	var out CredentialMetadata
	err := c.runWriteTxWithHook(ctx, hook, true, func(ctx context.Context, tx *sql.Tx) error {
		var e error
		out, e = c.RevokeLocalTx(ctx, tx, req)
		return e
	})
	if err != nil {
		return CredentialMetadata{}, err
	}
	return out, nil
}

// loadCredentialMetadataTx builds a metadata-only credential view including
// all retained version metadata (never secrets, nonces, ciphertexts or
// wrapped DEKs).
func loadCredentialMetadataTx(ctx context.Context, tx *sql.Tx, credentialID string) (CredentialMetadata, error) {
	cred, found, err := loadCredentialRowTx(ctx, tx, credentialID)
	if err != nil {
		return CredentialMetadata{}, err
	}
	if !found {
		return CredentialMetadata{}, fmt.Errorf("%w: credential does not exist", ErrCredentialNotFound)
	}
	out := CredentialMetadata{
		CredentialID: cred.CredentialID,
		ProviderID:   cred.ProviderID,
		Label:        cred.Label,
		Status:       cred.Status,
		CreatedAt:    cred.CreatedAt,
		UpdatedAt:    cred.UpdatedAt,
	}
	if cred.ActiveVersion.Valid {
		if cred.ActiveVersion.Int64 < 1 || cred.ActiveVersion.Int64 > math.MaxUint32 {
			return CredentialMetadata{}, fmt.Errorf("%w: stored active_version is invalid", ErrVaultDegraded)
		}
		v := uint32(cred.ActiveVersion.Int64)
		out.ActiveVersion = &v
	}
	rows, err := tx.QueryContext(ctx,
		`SELECT `+versionSelectColumns+` FROM vault_credential_versions
		 WHERE credential_id = ? ORDER BY version ASC`, credentialID)
	if err != nil {
		return CredentialMetadata{}, staticStoreFailure()
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		row, serr := scanVersionRow(rows.Scan)
		if serr != nil {
			if errors.Is(serr, ErrVaultDegraded) {
				return CredentialMetadata{}, serr
			}
			return CredentialMetadata{}, staticStoreFailure()
		}
		out.Versions = append(out.Versions, row.metadata())
	}
	if err := rows.Err(); err != nil {
		return CredentialMetadata{}, staticStoreFailure()
	}
	return out, nil
}

// GetCredential returns the metadata-only view of one credential. It never
// returns secret material and requires an unlocked vault.
func (c *Core) GetCredential(ctx context.Context, credentialID string) (CredentialMetadata, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateCredentialID(credentialID); err != nil {
		return CredentialMetadata{}, err
	}
	if err := c.checkUnlocked(); err != nil {
		return CredentialMetadata{}, err
	}
	var out CredentialMetadata
	if err := c.readTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, err = loadCredentialMetadataTx(ctx, tx, credentialID)
		return err
	}); err != nil {
		return CredentialMetadata{}, err
	}
	return out, nil
}

// ListCredentials returns metadata-only views of all credentials ordered by
// credential_id. It never returns secret material and requires an unlocked
// vault.
func (c *Core) ListCredentials(ctx context.Context) ([]CredentialMetadata, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := c.checkUnlocked(); err != nil {
		return nil, err
	}
	var out []CredentialMetadata
	if err := c.readTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT credential_id FROM vault_credentials ORDER BY credential_id ASC`)
		if err != nil {
			return staticStoreFailure()
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return staticStoreFailure()
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return staticStoreFailure()
		}
		if err := rows.Close(); err != nil {
			return staticStoreFailure()
		}
		for _, id := range ids {
			meta, err := loadCredentialMetadataTx(ctx, tx, id)
			if err != nil {
				return err
			}
			out = append(out, meta)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// decryptVersionRecord performs the envelope/AEAD decrypt of a stored
// version row using the unlocked KEK metadata. It does not check credential/
// provider status (DecryptForUseTx does that). The returned plaintext is owned
// by the caller and wiped on any failure; the DEK is wiped best effort.
func (c *Core) decryptVersionRecord(ctx context.Context, meta KEKMetadata, row versionRow) ([]byte, DecryptOutcome, error) {
	outcome := DecryptOutcome{
		Outcome:      OutcomeDenied,
		CredentialID: row.CredentialID,
		Version:      row.Version,
		ProviderID:   row.ProviderID,
	}
	deny := func(reason string, err error) ([]byte, DecryptOutcome, error) {
		outcome.ReasonCode = reason
		return nil, outcome, err
	}
	if row.SecretAlgorithmID != AlgorithmAES256GCM || row.DEKWrapAlgorithmID != AlgorithmAES256GCM ||
		len(row.SecretNonce) != SecretNonceSize || len(row.Ciphertext) < SecretTagSize+1 ||
		len(row.CiphertextSHA256) != 32 || len(row.DEKWrapNonce) != SecretNonceSize ||
		len(row.WrappedDEK) != WrappedDEKSize || !isLowerHex64(row.ProviderMetadataDigest) ||
		row.KEKVersion == 0 {
		return deny(ReasonCiphertextInvalid, fmt.Errorf("%w: stored envelope metadata is invalid", ErrCiphertextInvalid))
	}
	if row.KEKVersion != meta.KekVersion {
		return deny(ReasonKEKMismatch, fmt.Errorf("%w: version kek version does not match vault KEK", ErrKEKMismatch))
	}
	sum := sha256.Sum256(row.Ciphertext)
	if !constantTimeEqual32(sum[:], row.CiphertextSHA256) {
		return deny(ReasonCiphertextInvalid, fmt.Errorf("%w: stored ciphertext digest mismatch", ErrCiphertextInvalid))
	}
	secretAAD, err := SecretAAD(SecretAADFields{
		CredentialID:           row.CredentialID,
		ProviderID:             row.ProviderID,
		ProviderName:           row.ProviderName,
		AdapterID:              row.AdapterID,
		AuthScheme:             row.AuthScheme,
		ProviderMetadataDigest: row.ProviderMetadataDigest,
		CredentialVersion:      row.Version,
		AlgorithmID:            row.SecretAlgorithmID,
	})
	if err != nil {
		return deny(ReasonCiphertextInvalid, fmt.Errorf("%w: secret AAD inputs are invalid", ErrCiphertextInvalid))
	}
	wrapAAD, err := DEKWrapAAD(DEKWrapAADFields{
		CredentialID:      row.CredentialID,
		ProviderID:        row.ProviderID,
		CredentialVersion: row.Version,
		KekVersion:        row.KEKVersion,
		AlgorithmID:       row.DEKWrapAlgorithmID,
	})
	if err != nil {
		return deny(ReasonCiphertextInvalid, fmt.Errorf("%w: DEK wrap AAD inputs are invalid", ErrCiphertextInvalid))
	}
	var nonce [SecretNonceSize]byte
	copy(nonce[:], row.DEKWrapNonce)
	wrapped := keyprovider.WrappedKey{
		AlgorithmID: row.DEKWrapAlgorithmID,
		Nonce:       nonce,
		Ciphertext:  append([]byte(nil), row.WrappedDEK...),
	}
	if err := keyprovider.ValidateWrappedKey(wrapped); err != nil {
		return deny(ReasonCiphertextInvalid, fmt.Errorf("%w: wrapped DEK envelope is invalid", ErrCiphertextInvalid))
	}
	dek, err := c.providerUnwrapDEK(ctx, meta.KekVersion, wrapped, wrapAAD)
	if err != nil {
		return deny(ReasonDecryptFailed, fmt.Errorf("%w: DEK unwrap failed", ErrDecryptFailed))
	}
	if len(dek) != DEKSize {
		wipeBytes(dek)
		return deny(ReasonDecryptFailed, fmt.Errorf("%w: unwrapped DEK length is invalid", ErrDecryptFailed))
	}
	plaintext, err := openSecret(dek, row.SecretNonce, row.Ciphertext, secretAAD)
	wipeBytes(dek)
	if err != nil {
		if errors.Is(err, ErrCiphertextInvalid) {
			return deny(ReasonCiphertextInvalid, fmt.Errorf("%w: secret envelope is invalid", ErrCiphertextInvalid))
		}
		return deny(ReasonDecryptFailed, fmt.Errorf("%w: secret authentication failed", ErrDecryptFailed))
	}
	outcome.Outcome = OutcomeAllowed
	outcome.ReasonCode = ""
	return plaintext, outcome, nil
}

// DecryptForUseTx resolves and decrypts the active version of a credential
// inside the caller's transaction. Every well-formed request that reaches
// credential resolution returns a DecryptOutcome with outcome "allowed" or
// "denied" plus a static reason code; denied paths return no secret and a
// static typed error. Malformed input fails closed with ErrInvalidInput before
// any DB read. The plaintext is returned only in the single-use CredentialUse
// handle; the caller must Release/Use it and ensure it is wiped if the
// surrounding transaction/audit/anchor later fails.
func (c *Core) DecryptForUseTx(ctx context.Context, tx *sql.Tx, req DecryptRequest) (DecryptOutcome, *CredentialUse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if tx == nil {
		return DecryptOutcome{}, nil, fmt.Errorf("%w: nil transaction", ErrInvalidInput)
	}
	if err := validateDecryptRequest(req); err != nil {
		return DecryptOutcome{}, nil, err
	}
	meta, err := loadKEKMetaTx(ctx, tx)
	if err != nil {
		if errors.Is(err, ErrVaultNotInitialized) {
			return DecryptOutcome{
				Outcome:      OutcomeDenied,
				ReasonCode:   ReasonKEKMismatch,
				CredentialID: req.CredentialID,
			}, nil, fmt.Errorf("%w: vault KEK metadata is missing", ErrKEKMismatch)
		}
		return DecryptOutcome{}, nil, err
	}
	if verr := c.validateKEKMeta(meta, true); verr != nil {
		if errors.Is(verr, ErrVaultLocked) {
			return DecryptOutcome{}, nil, verr
		}
		return DecryptOutcome{
			Outcome:      OutcomeDenied,
			ReasonCode:   ReasonKEKMismatch,
			CredentialID: req.CredentialID,
		}, nil, fmt.Errorf("%w: vault KEK metadata mismatch", ErrKEKMismatch)
	}
	cred, found, err := loadCredentialRowTx(ctx, tx, req.CredentialID)
	if err != nil {
		return DecryptOutcome{}, nil, err
	}
	if !found {
		return DecryptOutcome{
			Outcome:      OutcomeDenied,
			ReasonCode:   ReasonCredentialNotFound,
			CredentialID: req.CredentialID,
		}, nil, fmt.Errorf("%w: credential does not exist", ErrCredentialNotFound)
	}
	outcome := DecryptOutcome{
		Outcome:      OutcomeDenied,
		CredentialID: cred.CredentialID,
		ProviderID:   cred.ProviderID,
	}
	deny := func(reason string, err error) (DecryptOutcome, *CredentialUse, error) {
		outcome.ReasonCode = reason
		return outcome, nil, err
	}
	switch cred.Status {
	case CredentialStatusRevokedLocal, CredentialStatusRevokedUpstream:
		return deny(ReasonCredentialRevoked, fmt.Errorf("%w: credential is revoked", ErrCredentialRevoked))
	case CredentialStatusSuspended:
		return deny(ReasonCredentialSuspended, fmt.Errorf("%w: credential is suspended", ErrCredentialSuspended))
	case CredentialStatusActive:
		// continue
	default:
		return deny(ReasonCredentialNotActive, fmt.Errorf("%w: credential is not active", ErrStateTransitionInvalid))
	}
	if !cred.ActiveVersion.Valid || cred.ActiveVersion.Int64 < 1 || cred.ActiveVersion.Int64 > math.MaxUint32 {
		return deny(ReasonVersionNotActive, fmt.Errorf("%w: credential has no active version", ErrVersionNotActive))
	}
	version := uint32(cred.ActiveVersion.Int64)
	outcome.Version = version
	verRow, found, err := loadVersionRowTx(ctx, tx, cred.CredentialID, version)
	if err != nil {
		return DecryptOutcome{}, nil, err
	}
	if !found || verRow.Status != VersionStatusActive {
		return deny(ReasonVersionNotActive, fmt.Errorf("%w: credential version is not active", ErrVersionNotActive))
	}
	if cred.ProviderID != verRow.ProviderID {
		return deny(ReasonProviderMetadataMismatch, fmt.Errorf("%w: version provider does not match credential provider", ErrProviderMetadataMismatch))
	}
	provider, found, err := loadProviderRowTx(ctx, tx, verRow.ProviderID)
	if err != nil {
		return DecryptOutcome{}, nil, err
	}
	if !found {
		return deny(ReasonProviderMetadataMismatch, fmt.Errorf("%w: provider row is missing", ErrProviderMetadataMismatch))
	}
	if err := verifyProviderRowDigest(provider); err != nil {
		return deny(ReasonProviderMetadataMismatch, fmt.Errorf("%w: provider metadata digest mismatch", ErrProviderMetadataMismatch))
	}
	if verRow.ProviderMetadataDigest != provider.MetadataDigest ||
		verRow.ProviderName != provider.ProviderName ||
		verRow.AdapterID != provider.AdapterID ||
		verRow.AuthScheme != provider.AuthScheme {
		return deny(ReasonProviderMetadataMismatch, fmt.Errorf("%w: version provider snapshot differs from current provider metadata", ErrProviderMetadataMismatch))
	}
	plaintext, decOutcome, derr := c.decryptVersionRecord(ctx, meta, verRow)
	if derr != nil {
		if plaintext != nil {
			wipeBytes(plaintext)
		}
		decOutcome.CredentialID = cred.CredentialID
		decOutcome.Version = version
		decOutcome.ProviderID = cred.ProviderID
		return decOutcome, nil, derr
	}
	use := &CredentialUse{
		secret:            plaintext,
		credentialID:      verRow.CredentialID,
		credentialVersion: verRow.Version,
		providerID:        verRow.ProviderID,
		providerName:      verRow.ProviderName,
		adapterID:         verRow.AdapterID,
		authScheme:        verRow.AuthScheme,
		algorithmID:       verRow.SecretAlgorithmID,
		providerDigest:    verRow.ProviderMetadataDigest,
	}
	return decOutcome, use, nil
}

// DecryptForUse is the audit-hook wrapper around DecryptForUseTx. It validates
// the request before any DB read (malformed input produces no audit hook
// call), requires a non-nil audit hook (fail closed without audit), invokes
// the hook inside the same transaction for both allowed and denied outcomes,
// commits the denied audit event, and returns plaintext only after commit via
// the scoped CredentialUse handle. Any hook failure wipes the decrypted
// buffer, rolls back, and returns a static audit error with no secret.
func (c *Core) DecryptForUse(ctx context.Context, req DecryptRequest, hook TxHook) (DecryptOutcome, *CredentialUse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateDecryptRequest(req); err != nil {
		return DecryptOutcome{}, nil, err
	}
	if hook == nil {
		return DecryptOutcome{}, nil, fmt.Errorf("%w: audit hook is required", ErrVaultAuditUnavailable)
	}
	if err := c.checkUnlocked(); err != nil {
		return DecryptOutcome{}, nil, err
	}
	var outcome DecryptOutcome
	var use *CredentialUse
	var opErr error
	var hookErr error
	txErr := c.st.WriteTx(ctx, func(tx *sql.Tx) error {
		o, u, e := c.DecryptForUseTx(ctx, tx, req)
		outcome, use = o, u
		if e != nil && o.Outcome != OutcomeDenied {
			opErr = e
			return e
		}
		opErr = e
		if herr := hook(ctx, tx); herr != nil {
			hookErr = herr
			return herr
		}
		return nil
	})
	if hookErr != nil {
		if use != nil {
			use.Release()
		}
		return outcome, nil, mapAuditHookError(hookErr)
	}
	if txErr != nil {
		if use != nil {
			use.Release()
		}
		if opErr != nil {
			return outcome, nil, opErr
		}
		return DecryptOutcome{}, nil, staticStoreFailure()
	}
	if opErr != nil {
		if use != nil {
			use.Release()
		}
		return outcome, nil, opErr
	}
	return outcome, use, nil
}
