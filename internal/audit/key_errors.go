package audit

import "errors"

// Typed fail-closed audit key-custody errors.
// Error messages are static sentinels and never include key material,
// passphrase, wrapped key bytes, provider text or canary values.
var (
	ErrProviderUnavailable    = errors.New("audit: audit key provider unavailable (fail closed)")
	ErrProviderLocked         = errors.New("audit: audit key provider locked (fail closed)")
	ErrProviderDenied         = errors.New("audit: audit key provider denied access (fail closed)")
	ErrProviderNotFound       = errors.New("audit: audit key provider item not found (fail closed)")
	ErrProviderFailed         = errors.New("audit: audit key provider failed (fail closed)")
	ErrRootNotInitialized     = errors.New("audit: audit root not initialized (fail closed)")
	ErrRootAlreadyInitialized = errors.New("audit: audit root already initialized (fail closed)")
	ErrRootItemExists         = errors.New("audit: audit root provider item already exists (fail closed)")
	ErrWrappedRootInvalid     = errors.New("audit: wrapped audit root item invalid (fail closed)")
	ErrKeyCustodyFailed       = errors.New("audit: audit key custody failed (fail closed)")
	ErrKeyMetadataMismatch    = errors.New("audit: audit key metadata mismatch (fail closed)")
	ErrLineageMismatch        = errors.New("audit: audit root lineage does not match provider item (fail closed)")
)
