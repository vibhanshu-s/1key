package vault

// Vault domain types, request/result metadata and state-machine validation. Views returned by the
// vault are metadata-only: they never carry plaintext secrets, DEKs, KEKs,
// nonces, wrapped DEKs or ciphertexts.

import (
	"context"
	"database/sql"
	"fmt"

	"1api.local/core/internal/keyprovider"
)

// Phase 2 pins scope_org to "local" for every vault event. Any other value fails closed.
const ScopeOrgLocal = "local"

// Credential status values (schema CHECK allowlist).
const (
	CredentialStatusImported        = "imported"
	CredentialStatusActive          = "active"
	CredentialStatusSuspended       = "suspended"
	CredentialStatusRevokedLocal    = "revoked_local"
	CredentialStatusRevokedUpstream = "revoked_upstream"
	CredentialStatusPurged          = "purged"
)

// Credential version status values (schema CHECK allowlist). The
// revoked_upstream status is accepted by the schema CHECK.
const (
	VersionStatusPending         = "pending"
	VersionStatusActive          = "active"
	VersionStatusRetired         = "retired"
	VersionStatusRevokedLocal    = "revoked_local"
	VersionStatusRevokedUpstream = "revoked_upstream"
	VersionStatusPurged          = "purged"
)

// Decrypt-for-use outcome values (audit metadata).
const (
	OutcomeAllowed = "allowed"
	OutcomeDenied  = "denied"
)

// Static decrypt-for-use denial reason codes.
const (
	ReasonCredentialNotFound       = "credential_not_found"
	ReasonCredentialRevoked        = "credential_revoked"
	ReasonCredentialSuspended      = "credential_suspended"
	ReasonCredentialNotActive      = "credential_not_active"
	ReasonVersionNotActive         = "version_not_active"
	ReasonProviderMetadataMismatch = "provider_metadata_mismatch"
	ReasonKEKMismatch              = "kek_mismatch"
	ReasonCiphertextInvalid        = "ciphertext_invalid"
	ReasonDecryptFailed            = "decrypt_failed"
)

// TxHook is invoked inside the same SQLite write transaction as the vault
// mutation or decrypt attempt, before commit. It is the audit integration
// seam for an AppendTx audit append (or an AnchorWriter.AppendWithTx
// mutate callback) runs in the same transaction, and a hook error rolls back
// the whole transaction fail closed. A nil hook is rejected fail closed (audit is required).
type TxHook func(ctx context.Context, tx *sql.Tx) error

// ProviderRecord is operator-supplied upstream provider configuration
// (non-secret metadata only). MetadataJSON is validated and canonicalized on
// write; MetadataDigest is computed by the vault.
type ProviderRecord struct {
	ProviderID   string
	ProviderName string
	AdapterID    string
	BaseURL      string
	AuthScheme   string
	MetadataJSON string
}

// Provider is a persisted vault_providers row view.
type Provider struct {
	ProviderRecord
	MetadataDigest string
	CreatedAt      string
	UpdatedAt      string
}

// KEKMetadata is the single vault_kek_meta row view (never key material).
type KEKMetadata struct {
	KekVersion      uint32
	ProviderKind    keyprovider.ProviderKind
	ProtectionLevel string
	AlgorithmID     string
	CreatedAt       string
	UpdatedAt       string
}

// ImportRequest is the core import input.
type ImportRequest struct {
	// Expected, when set, must be exactly the stored provider record, or the
	// import is refused before anything is encrypted.
	Expected   *ProviderRecord
	Actor      string
	Purpose    string
	ScopeOrg   string
	ProviderID string
	Label      string
	Secret     []byte
}

// RotateRequest rotates a credential to a new active version with a fresh
// DEK while retaining the old encrypted version.
type RotateRequest struct {
	// Expected: see ImportRequest.Expected.
	Expected     *ProviderRecord
	Actor        string
	Purpose      string
	ScopeOrg     string
	CredentialID string
	NewSecret    []byte
}

// RevokeLocalRequest marks a credential and all non-purged versions
// revoked_local immediately.
type RevokeLocalRequest struct {
	Actor        string
	Purpose      string
	ScopeOrg     string
	CredentialID string
	ReasonCode   string
}

// DecryptRequest is an internal decrypt-for-use request (no admin/UI/API
// read-secret path).
type DecryptRequest struct {
	Actor        string
	Purpose      string
	ScopeOrg     string
	CredentialID string
}

// VersionMetadata is the metadata-only view of one credential version.
type VersionMetadata struct {
	CredentialID           string
	Version                uint32
	Status                 string
	ProviderID             string
	ProviderName           string
	AdapterID              string
	AuthScheme             string
	ProviderMetadataDigest string
	SecretAlgorithmID      string
	DEKWrapAlgorithmID     string
	KEKVersion             uint32
	CreatedAt              string
	ActivatedAt            *string
	RetiredAt              *string
	RevokedAt              *string
	PurgedAt               *string
}

// CredentialMetadata is the metadata-only view of a credential and its
// versions. It never contains secret bytes, nonces, ciphertext or wrapped
// DEKs.
type CredentialMetadata struct {
	CredentialID  string
	ProviderID    string
	Label         string
	Status        string
	ActiveVersion *uint32
	CreatedAt     string
	UpdatedAt     string
	Versions      []VersionMetadata
}

// DecryptOutcome is the non-secret outcome metadata for a decrypt-for-use
// attempt.
type DecryptOutcome struct {
	Outcome      string
	ReasonCode   string
	CredentialID string
	Version      uint32
	ProviderID   string
}

func validateCommonAuditFields(actor, purpose, scopeOrg string) error {
	if err := validateBoundedText("actor", actor, 1, 256); err != nil {
		return err
	}
	if err := validateBoundedText("purpose", purpose, 1, 512); err != nil {
		return err
	}
	if scopeOrg != ScopeOrgLocal {
		return fmt.Errorf("%w: scope_org must be %q", ErrInvalidInput, ScopeOrgLocal)
	}
	return nil
}

func validateCredentialID(credentialID string) error {
	return validateBoundedText("credential_id", credentialID, 1, MaxIdentifierBytes)
}

func validateProviderID(providerID string) error {
	return validateBoundedText("provider_id", providerID, 1, MaxIdentifierBytes)
}

func validateImportRequest(req ImportRequest) error {
	if err := validateCommonAuditFields(req.Actor, req.Purpose, req.ScopeOrg); err != nil {
		return err
	}
	if err := validateProviderID(req.ProviderID); err != nil {
		return err
	}
	if err := validateBoundedText("label", req.Label, 1, 256); err != nil {
		return err
	}
	if err := validateBoundedSecret(req.Secret); err != nil {
		return err
	}
	return nil
}

func validateRotateRequest(req RotateRequest) error {
	if err := validateCommonAuditFields(req.Actor, req.Purpose, req.ScopeOrg); err != nil {
		return err
	}
	if err := validateCredentialID(req.CredentialID); err != nil {
		return err
	}
	if err := validateBoundedSecret(req.NewSecret); err != nil {
		return err
	}
	return nil
}

func validateRevokeLocalRequest(req RevokeLocalRequest) error {
	if err := validateCommonAuditFields(req.Actor, req.Purpose, req.ScopeOrg); err != nil {
		return err
	}
	if err := validateCredentialID(req.CredentialID); err != nil {
		return err
	}
	if err := validateBoundedText("reason_code", req.ReasonCode, 1, 128); err != nil {
		return err
	}
	return nil
}

func validateDecryptRequest(req DecryptRequest) error {
	if err := validateCommonAuditFields(req.Actor, req.Purpose, req.ScopeOrg); err != nil {
		return err
	}
	return validateCredentialID(req.CredentialID)
}

func validateProviderRecord(rec ProviderRecord) (ProviderRecord, string, error) {
	if err := validateProviderID(rec.ProviderID); err != nil {
		return ProviderRecord{}, "", err
	}
	if err := validateBoundedText("provider_name", rec.ProviderName, 1, MaxProviderNameBytes); err != nil {
		return ProviderRecord{}, "", err
	}
	if err := validateBoundedText("adapter_id", rec.AdapterID, 1, MaxAdapterIDBytes); err != nil {
		return ProviderRecord{}, "", err
	}
	if err := validateBoundedText("base_url", rec.BaseURL, 1, maxProviderBaseURLLength); err != nil {
		return ProviderRecord{}, "", err
	}
	if err := validateBoundedText("auth_scheme", rec.AuthScheme, 1, MaxAuthSchemeBytes); err != nil {
		return ProviderRecord{}, "", err
	}
	canonicalMeta, err := CanonicalProviderMetadataJSON(rec.MetadataJSON)
	if err != nil {
		return ProviderRecord{}, "", err
	}
	rec.MetadataJSON = canonicalMeta
	digest, err := ComputeProviderMetadataDigest(rec.ProviderName, rec.AdapterID, rec.BaseURL, rec.AuthScheme, rec.MetadataJSON)
	if err != nil {
		return ProviderRecord{}, "", err
	}
	return rec, digest, nil
}

// ValidateCredentialTransition reports whether a credential status
// transition is allowed by the Phase 2 state machine. Purge is
// reachable only from revoked_local/revoked_upstream (never directly from
// active, suspended or imported); every other disallowed transition fails
// closed with ErrStateTransitionInvalid.
func ValidateCredentialTransition(from, to string) error {
	allowed := false
	switch from {
	case CredentialStatusImported:
		allowed = to == CredentialStatusActive || to == CredentialStatusRevokedLocal
	case CredentialStatusActive:
		allowed = to == CredentialStatusSuspended || to == CredentialStatusActive || to == CredentialStatusRevokedLocal
	case CredentialStatusSuspended:
		allowed = to == CredentialStatusActive || to == CredentialStatusRevokedLocal
	case CredentialStatusRevokedLocal:
		allowed = to == CredentialStatusRevokedUpstream || to == CredentialStatusPurged
	case CredentialStatusRevokedUpstream:
		allowed = to == CredentialStatusPurged
	}
	if !allowed {
		return fmt.Errorf("%w: credential transition is not allowed", ErrStateTransitionInvalid)
	}
	return nil
}

// ValidateVersionTransition reports whether a credential version status
// transition is allowed by the Phase 2 state machine. Purge is
// reachable only from revoked_local/revoked_upstream. Decision:
// pending -> revoked_local is allowed so local revocation of an `imported`
// credential marks every non-purged version (including a pending one)
// revoked_local in one transaction, consistent with §6.4.
func ValidateVersionTransition(from, to string) error {
	allowed := false
	switch from {
	case VersionStatusPending:
		allowed = to == VersionStatusActive || to == VersionStatusRevokedLocal
	case VersionStatusActive:
		allowed = to == VersionStatusRetired || to == VersionStatusRevokedLocal
	case VersionStatusRetired:
		allowed = to == VersionStatusRevokedLocal
	case VersionStatusRevokedLocal:
		allowed = to == VersionStatusRevokedUpstream || to == VersionStatusPurged
	case VersionStatusRevokedUpstream:
		allowed = to == VersionStatusPurged
	}
	if !allowed {
		return fmt.Errorf("%w: version transition is not allowed", ErrStateTransitionInvalid)
	}
	return nil
}

func credentialUsabilityError(status string) error {
	switch status {
	case CredentialStatusActive:
		return nil
	case CredentialStatusSuspended:
		return fmt.Errorf("%w: credential is suspended", ErrCredentialSuspended)
	case CredentialStatusRevokedLocal, CredentialStatusRevokedUpstream:
		return fmt.Errorf("%w: credential is revoked", ErrCredentialRevoked)
	default:
		return fmt.Errorf("%w: credential is not active", ErrStateTransitionInvalid)
	}
}
