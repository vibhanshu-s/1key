package audit

import "errors"

// Sentinel errors returned by the audit package. Every non-nil error means
// the caller must deny / fail closed. Error messages never contain
// key material, raw database contents, signatures or other sensitive bytes.
var (
	ErrInvalidInput               = errors.New("audit: invalid input")
	ErrInvalidTransaction         = errors.New("audit: invalid transaction")
	ErrInvalidEvent               = errors.New("audit: invalid audit event")
	ErrSchemaUnsupported          = errors.New("audit: unsupported audit schema version (fail closed)")
	ErrSignerUnavailable          = errors.New("audit: audit signing key unavailable (fail closed)")
	ErrInvalidSigningKey          = errors.New("audit: invalid audit signing key (fail closed)")
	ErrUnsupportedAlgorithm       = errors.New("audit: unsupported signature algorithm (fail closed)")
	ErrInvalidRotation            = errors.New("audit: invalid audit key rotation event (fail closed)")
	ErrTampered                   = errors.New("audit: audit chain integrity violation (fail closed)")
	ErrKeyUnavailable             = errors.New("audit: audit key metadata unavailable (fail closed)")
	ErrKeyMetadata                = errors.New("audit: invalid audit key metadata (fail closed)")
	ErrKeyNotActive               = errors.New("audit: signing key version not active at sequence (fail closed)")
	ErrRevokedKeySignature        = errors.New("audit: audit row signed by revoked key version (fail closed)")
	ErrLineageRecoveryUnsupported = errors.New("audit: root-lineage recovery event requires lineage validation (fail closed)")
	// Rotation events: unknown purpose, disposition or version.
	ErrUnknownKeyPurpose                   = errors.New("audit: unknown or non-canonical audit key purpose (fail closed)")
	ErrInvalidRotationDisposition          = errors.New("audit: invalid key rotation disposition (fail closed)")
	ErrUnsupportedRotationStatementVersion = errors.New("audit: unsupported rotation statement version (fail closed)")
	ErrLegacyRotationStatementUnsupported  = errors.New("audit: legacy rotation statement unsupported (fail closed)")
)
