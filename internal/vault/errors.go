package vault

// Errors of the vault. They are fixed texts and never contain a secret.

import (
	"errors"
	"fmt"

	"1api.local/core/internal/keyprovider"
)

var (
	ErrVaultNotInitialized      = errors.New("vault: not initialized (fail closed)")
	ErrVaultAlreadyInitialized  = errors.New("vault: already initialized (fail closed)")
	ErrVaultNotEmpty            = errors.New("vault: vault is not empty (fail closed)")
	ErrVaultLocked              = errors.New("vault: locked or closed (fail closed)")
	ErrVaultAuditUnavailable    = errors.New("vault: audit prerequisite unavailable (fail closed)")
	ErrVaultDegraded            = errors.New("vault: degraded fail-closed state")
	ErrVaultSchemaRequired      = errors.New("vault: vault schema migration v2 is required (fail closed)")
	ErrKEKUnavailable           = errors.New("vault: KEK unavailable or unrecoverable (fail closed)")
	ErrKEKMismatch              = errors.New("vault: KEK metadata mismatch (fail closed)")
	ErrRecoveryMaterialInvalid  = errors.New("vault: recovery material invalid (fail closed)")
	ErrDecryptFailed            = errors.New("vault: decrypt authentication failed (fail closed)")
	ErrCiphertextInvalid        = errors.New("vault: ciphertext envelope invalid (fail closed)")
	ErrProviderMetadataMismatch = errors.New("vault: provider metadata mismatch (fail closed)")
	ErrCredentialNotFound       = errors.New("vault: credential not found (fail closed)")
	ErrCredentialRevoked        = errors.New("vault: credential revoked (fail closed)")
	ErrCredentialSuspended      = errors.New("vault: credential suspended (fail closed)")
	ErrVersionNotActive         = errors.New("vault: credential version is not active (fail closed)")
	ErrStateTransitionInvalid   = errors.New("vault: state transition invalid (fail closed)")
	ErrAlreadyRevokedUpstream   = errors.New("vault: credential already revoked upstream (fail closed)")
	ErrRevocationUnconfirmed    = errors.New("vault: upstream revocation not confirmed (fail closed)")
	ErrBackupInvalid            = errors.New("vault: backup archive invalid (fail closed)")
	ErrBackupTampered           = errors.New("vault: backup archive tampered (fail closed)")
	ErrKEKDeleteFailed          = errors.New("vault: KEK delete failed (fail closed)")
	ErrInvalidInput             = errors.New("vault: invalid input")
	ErrClockInvalid             = errors.New("vault: clock returned an invalid timestamp (fail closed)")
	ErrCryptoFailed             = errors.New("vault: cryptographic random source or cipher failed (fail closed)")
)

// Provider sentinels are shared with internal/keyprovider so vault callers
// and provider implementations compare the same static sentinel values.
var (
	ErrKEKAlreadyExists     = keyprovider.ErrKEKAlreadyExists
	ErrProviderUnavailable  = keyprovider.ErrProviderUnavailable
	ErrProviderLocked       = keyprovider.ErrProviderLocked
	ErrProviderDenied       = keyprovider.ErrProviderDenied
	ErrProviderNotFound     = keyprovider.ErrProviderNotFound
	ErrProviderFailed       = keyprovider.ErrProviderFailed
	ErrProviderLabelInvalid = keyprovider.ErrProviderLabelInvalid
)

// staticProviderError maps any provider error to a static provider sentinel
// without embedding raw provider text. Unknown errors fail closed as
// ErrProviderFailed.
func staticProviderError(err error) error {
	if err == nil {
		return nil
	}
	for _, sentinel := range []error{
		keyprovider.ErrProviderUnavailable,
		keyprovider.ErrProviderLocked,
		keyprovider.ErrProviderDenied,
		keyprovider.ErrProviderNotFound,
		keyprovider.ErrKEKAlreadyExists,
		keyprovider.ErrProviderFailed,
		keyprovider.ErrProviderLabelInvalid,
		keyprovider.ErrInvalidInput,
	} {
		if errors.Is(err, sentinel) {
			return sentinel
		}
	}
	return keyprovider.ErrProviderFailed
}

// staticStoreFailure is the vault's fail-closed view of a datastore error: it
// deliberately drops raw SQLite diagnostics and filesystem paths.
func staticStoreFailure() error {
	return fmt.Errorf("%w: datastore operation failed", ErrVaultDegraded)
}

// mapAuditHookError maps an audit-hook failure to a static vault sentinel
// without including the hook's error text (which may contain raw provider or
// SQLite diagnostics). Existing vault sentinels are preserved.
func mapAuditHookError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, ErrVaultAuditUnavailable):
		return fmt.Errorf("%w: audit hook rejected", ErrVaultAuditUnavailable)
	case errors.Is(err, ErrVaultDegraded):
		return fmt.Errorf("%w: audit hook failed", ErrVaultDegraded)
	case errors.Is(err, ErrVaultLocked):
		return err
	default:
		return fmt.Errorf("%w: audit hook rejected", ErrVaultAuditUnavailable)
	}
}
