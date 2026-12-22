package audit

import (
	"context"
	"errors"
	"fmt"
	"unicode/utf8"
)

// ProviderKind says how the root is protected.
type ProviderKind string

const (
	ProviderKindOSStore    ProviderKind = "os-store"
	ProviderKindPassphrase ProviderKind = "passphrase"
)

// String returns the canonical provider_kind value stored in key metadata.
func (k ProviderKind) String() string { return string(k) }

// Honest protection-level labels. Never
// "hardware-backed" unless a hardware provider is actually in use.
const (
	ProtectionLevelOSStore    = "OS credential store (software-managed)"
	ProtectionLevelPassphrase = "passphrase (Argon2id)"
)

// Audit ROOT item identity constants. The audit root is a separate provider
// item from the vault KEK (distinct OS-store service/account and distinct
// passphrase-wrapped key item file).
const (
	RootItemPurpose            = "audit_root"
	KeyItemsDirName            = "keys"
	PassphraseRootItemFileName = "audit-root.v1.json"
	VaultKEKItemFileName       = "vault-kek.v1.json"
)

// ProviderInfo is the non-secret provider availability/protection metadata
// returned by RootProvider.Probe.
type ProviderInfo struct {
	Kind            ProviderKind
	ProtectionLevel string
}

// Validate enforces honest MVP labels: a known provider kind with its exact
// protection label. Unknown kinds, "hardware-backed", or mismatched labels are
// rejected fail closed.
func (p ProviderInfo) Validate() error {
	switch p.Kind {
	case ProviderKindOSStore:
		if p.ProtectionLevel != ProtectionLevelOSStore {
			return fmt.Errorf("%w: dishonest OS-store protection label", ErrProviderFailed)
		}
	case ProviderKindPassphrase:
		if p.ProtectionLevel != ProtectionLevelPassphrase {
			return fmt.Errorf("%w: dishonest passphrase protection label", ErrProviderFailed)
		}
	default:
		return fmt.Errorf("%w: unsupported or dishonest provider kind", ErrProviderFailed)
	}
	return nil
}

// RootRecord is the stored audit ROOT item: the non-secret lineage identifier
// and the 32-byte secret ROOT. Root bytes must never be logged, persisted in
// plaintext, included in errors, or exported.
type RootRecord struct {
	RootLineage string
	Root        []byte
}

// RootProvider creates and loads the audit root. It never deletes one.
type RootProvider interface {
	Probe(ctx context.Context) (ProviderInfo, error)
	// CreateRoot stores a new audit ROOT item and must fail closed if the
	// item already exists (never silently overwrite an existing ROOT).
	CreateRoot(ctx context.Context, rec RootRecord) error
	LoadRoot(ctx context.Context) (RootRecord, error)
	// ReplaceRoot atomically replaces (or creates after loss) the ROOT item
	// for an explicit audited new-lineage recovery only.
	ReplaceRoot(ctx context.Context, rec RootRecord) error
}

func validateRootRecord(rec RootRecord) error {
	if rec.RootLineage == "" || !utf8.ValidString(rec.RootLineage) {
		return fmt.Errorf("%w: root lineage is invalid", ErrProviderFailed)
	}
	if len(rec.Root) != RootKeySize {
		return fmt.Errorf("%w: audit root length is invalid", ErrProviderFailed)
	}
	return nil
}

// sanitizeProviderError maps any provider error to a static typed sentinel,
// dropping error text that could contain canary/key material.
func sanitizeProviderError(err error) error {
	if err == nil {
		return nil
	}
	for _, sentinel := range []error{
		ErrProviderUnavailable,
		ErrProviderLocked,
		ErrProviderDenied,
		ErrProviderNotFound,
		ErrProviderFailed,
		ErrRootItemExists,
	} {
		if errors.Is(err, sentinel) {
			return sentinel
		}
	}
	return ErrProviderFailed
}
