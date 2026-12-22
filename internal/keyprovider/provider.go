package keyprovider

// What the vault needs from whatever keeps its key-encryption key (KEK). The
// provider makes, saves, opens and uses the KEK; the vault never sees it.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// ProviderKind is the closed allowlist of vault KEK provider kinds. The zero
// value is invalid and is never treated as a default (no silent fallback).
type ProviderKind string

const (
	// KindOSStore selects an OS credential-store backed KEK provider (Linux/macOS fail
	// closed as designed).
	KindOSStore ProviderKind = "os-store"
	// KindPassphrase selects the explicit Argon2id passphrase-wrapped KEK
	// item provider.
	KindPassphrase ProviderKind = "passphrase"
)

// Honest closed protection-level labels. Any other label (including
// "hardware-backed", "TPM", "Secure Enclave") is rejected fail closed.
const (
	ProtectionLevelOSStore     = "OS credential store (software-managed)"
	ProtectionLevelPassphrase  = "passphrase (Argon2id)"
	AlgorithmAES256GCM         = "AES-256-GCM"
	WrappedDEKSize             = 48
	KEKSize                    = 32
	NonceSize                  = 12
	maxPassphraseMaterialBytes = 1024
	maxTargetComponentLen      = 128
)

// Concurrency contract: a vault Core serializes its provider method calls
// (Unlock/WrapDEK/UnwrapDEK/Probe/Close) with a mutex, so Close never races an
// in-flight provider call; when Core.Close starts during a provider call, the
// call finishes and Core fails closed with ErrVaultLocked before provider
// Close runs. Direct users of a KEKProvider must likewise not call Close
// concurrently with other methods; implementations may assume no method is
// called after Close and must fail closed if called after Close.

// ProviderOptions is the only construction/unlock input surface for a vault
// KEK provider. Callers (selection policy / vault service) must choose
// Kind explicitly; there is no zero-value default and no implicit fallback to
// another provider kind.
type ProviderOptions struct {
	Kind    ProviderKind // "os-store" | "passphrase" (closed allowlist; no default fallback)
	DataDir string       // passphrase mode: must resolve to <data-dir>/keys
	Target  string       // OS-store mode only: service/account target (e.g. "1api.vault/kek-v1")
	// Passphrase material (passphrase mode only; []byte copied by the
	// provider, wiped on Close; nil/empty for OS-store). Supplied from masked
	// CLI/input or explicit config, never argv/env/log/disk.
	UnlockMaterial []byte
}

// ProviderInfo is the non-secret provider description returned by Probe: kind
// and honest protection level only (never key material).
type ProviderInfo struct {
	Kind            ProviderKind
	ProtectionLevel string
	AlgorithmID     string
}

// KEKInfo is non-secret metadata about one versioned KEK item. It never
// contains KEK bytes.
type KEKInfo struct {
	Kind            ProviderKind
	ProtectionLevel string
	KekVersion      uint32
	AlgorithmID     string
}

// WrappedKey is an AES-256-GCM wrapped DEK (or KEK): algorithm id, 96-bit
// nonce and ciphertext (32-byte plaintext key + 16-byte tag = 48 bytes).
type WrappedKey struct {
	AlgorithmID string
	Nonce       [NonceSize]byte
	Ciphertext  []byte
}

// KEKProvider is the vault KEK provider contract. Implementations keep KEK
// material inside provider-owned memory; no method returns KEK bytes.
//
// Error contract: every failure maps to one of the static typed sentinels in
// this package (ErrProviderUnavailable, ErrProviderLocked, ErrProviderDenied,
// ErrProviderNotFound, ErrKEKAlreadyExists, ErrProviderFailed,
// ErrProviderLabelInvalid, ErrInvalidInput). Implementations must never
// include raw OS/provider text, item payloads, paths or key material in
// errors. Close wipes provider-owned KEK/passphrase buffers best effort; later
// calls fail closed.
type KEKProvider interface {
	// Probe returns kind and honest protection level; never secret.
	Probe(ctx context.Context) (ProviderInfo, error)
	// CreateKEK generates a fresh 32-byte CSPRNG KEK inside the provider and
	// stores it at the versioned item for kekVersion; fails closed if that
	// item already exists.
	CreateKEK(ctx context.Context, kekVersion uint32) (KEKInfo, error)
	// Unlock derives/loads the KEK for kekVersion into provider-owned memory,
	// failing closed if missing/locked/tampered/metadata mismatch. No KEK
	// bytes are returned to the vault.
	Unlock(ctx context.Context, kekVersion uint32) (KEKInfo, error)
	// ReplaceKEK is the explicit restore/orphan/rewrap primitive: provider
	// generates and stores a fresh 32-byte CSPRNG KEK at kekVersion (never
	// imports caller KEK bytes); fails closed unless the item is absent or
	// replaceExisting is explicitly true.
	ReplaceKEK(ctx context.Context, kekVersion uint32, replaceExisting bool) (KEKInfo, error)
	// WrapDEK wraps a 32-byte DEK with the provider-owned KEK for kekVersion
	// using AES-256-GCM, a fresh random 96-bit nonce and the supplied AAD.
	WrapDEK(ctx context.Context, kekVersion uint32, plaintextDEK, aad []byte) (WrappedKey, error)
	// UnwrapDEK authenticates and unwraps a wrapped DEK. The returned plaintext
	// DEK is owned by the caller and must be wiped after use.
	UnwrapDEK(ctx context.Context, kekVersion uint32, wrapped WrappedKey, aad []byte) ([]byte, error)
	// DeleteKEK removes the versioned item for kekVersion (explicit audited
	// cleanup); fails closed on errors.
	DeleteKEK(ctx context.Context, kekVersion uint32) error
	// Close wipes provider-owned KEK/passphrase buffers best effort; later
	// calls fail closed.
	Close() error
}

// Static provider sentinels (vault aliases the ones in the vault sentinel
// family). Messages never include key material or raw provider text.
var (
	ErrProviderUnavailable  = errors.New("keyprovider: provider unavailable or unimplemented (fail closed)")
	ErrProviderLocked       = errors.New("keyprovider: provider locked (fail closed)")
	ErrProviderDenied       = errors.New("keyprovider: provider access denied (fail closed)")
	ErrProviderNotFound     = errors.New("keyprovider: KEK item not found (fail closed)")
	ErrKEKAlreadyExists     = errors.New("keyprovider: KEK item already exists; refusing to overwrite (fail closed)")
	ErrProviderFailed       = errors.New("keyprovider: provider operation failed (fail closed)")
	ErrProviderLabelInvalid = errors.New("keyprovider: dishonest or unsupported protection label (fail closed)")
	ErrInvalidInput         = errors.New("keyprovider: invalid input")
)

// ValidateProviderOptions validates explicit provider construction inputs. It
// never selects a default kind and never accepts KMK/key material for
// CreateKEK/ReplaceKEK (UnlockMaterial is passphrase bytes only, accepted
// solely for KindPassphrase).
func ValidateProviderOptions(opts ProviderOptions) error {
	switch opts.Kind {
	case KindOSStore:
		if len(opts.UnlockMaterial) != 0 {
			return fmt.Errorf("%w: OS-store mode does not accept unlock material", ErrInvalidInput)
		}
		if opts.DataDir != "" {
			if strings.ContainsRune(opts.DataDir, 0) {
				return fmt.Errorf("%w: data directory path is invalid", ErrInvalidInput)
			}
		}
		if err := ValidateTarget(opts.Target); err != nil {
			return err
		}
		return nil
	case KindPassphrase:
		if opts.Target != "" {
			return fmt.Errorf("%w: passphrase mode does not accept an OS-store target", ErrInvalidInput)
		}
		if strings.TrimSpace(opts.DataDir) == "" || strings.ContainsRune(opts.DataDir, 0) || !utf8.ValidString(opts.DataDir) {
			return fmt.Errorf("%w: passphrase mode requires a valid data directory", ErrInvalidInput)
		}
		if len(opts.UnlockMaterial) == 0 {
			return fmt.Errorf("%w: passphrase mode requires non-empty unlock material", ErrInvalidInput)
		}
		if len(opts.UnlockMaterial) > maxPassphraseMaterialBytes {
			return fmt.Errorf("%w: unlock material is too large", ErrInvalidInput)
		}
		return nil
	default:
		return fmt.Errorf("%w: provider kind is required and must be explicitly selected", ErrInvalidInput)
	}
}

// ValidateTarget validates an OS-store service/account target of the form
// "<service>/<account>" where each component is 1..128 bytes of
// [A-Za-z0-9._-] (for example "1api.vault/kek-v1"). It rejects path
// separators other than the single service/account delimiter, empty
// components, whitespace, control characters and NUL.
func ValidateTarget(target string) error {
	if target == "" || !utf8.ValidString(target) {
		return fmt.Errorf("%w: target is required and must be valid UTF-8", ErrInvalidInput)
	}
	if strings.Count(target, "/") != 1 {
		return fmt.Errorf("%w: target must be <service>/<account>", ErrInvalidInput)
	}
	parts := strings.SplitN(target, "/", 2)
	for _, part := range parts {
		if err := validateTargetComponent(part); err != nil {
			return err
		}
	}
	return nil
}

func validateTargetComponent(component string) error {
	if len(component) == 0 || len(component) > maxTargetComponentLen {
		return fmt.Errorf("%w: target component length is invalid", ErrInvalidInput)
	}
	for i := 0; i < len(component); i++ {
		c := component[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			continue
		}
		return fmt.Errorf("%w: target contains a disallowed character", ErrInvalidInput)
	}
	return nil
}

// ValidateProviderInfo enforces the honest closed label allowlist. Only
// (KindOSStore, ProtectionLevelOSStore) and (KindPassphrase,
// ProtectionLevelPassphrase) are accepted; every other kind/label pair
// (including "hardware-backed", "TPM" or "Secure Enclave") fails closed.
func ValidateProviderInfo(info ProviderInfo) error {
	expectedLabel, ok := honestLabelForKind(info.Kind)
	if !ok {
		return fmt.Errorf("%w: unsupported provider kind", ErrProviderLabelInvalid)
	}
	if info.ProtectionLevel != expectedLabel {
		return fmt.Errorf("%w: protection level does not match provider kind", ErrProviderLabelInvalid)
	}
	if info.AlgorithmID != AlgorithmAES256GCM {
		return fmt.Errorf("%w: unsupported KEK algorithm", ErrProviderLabelInvalid)
	}
	return nil
}

// ValidateKEKInfo validates non-secret KEK metadata against the honest closed
// allowlist and requires a non-zero kek version and AES-256-GCM.
func ValidateKEKInfo(info KEKInfo) error {
	if info.KekVersion == 0 {
		return fmt.Errorf("%w: kek version must be >= 1", ErrInvalidInput)
	}
	expectedLabel, ok := honestLabelForKind(info.Kind)
	if !ok {
		return fmt.Errorf("%w: unsupported provider kind", ErrProviderLabelInvalid)
	}
	if info.ProtectionLevel != expectedLabel {
		return fmt.Errorf("%w: protection level does not match provider kind", ErrProviderLabelInvalid)
	}
	if info.AlgorithmID != AlgorithmAES256GCM {
		return fmt.Errorf("%w: unsupported KEK algorithm", ErrProviderLabelInvalid)
	}
	return nil
}

// ValidateWrappedKey validates a provider-produced wrapped key envelope:
// AES-256-GCM, a non-zero 96-bit nonce and a 48-byte ciphertext (32-byte key
// plus 16-byte tag). Malformed provider output fails closed as
// ErrProviderFailed.
func ValidateWrappedKey(w WrappedKey) error {
	if w.AlgorithmID != AlgorithmAES256GCM {
		return fmt.Errorf("%w: wrapped key algorithm is not supported", ErrProviderFailed)
	}
	if len(w.Ciphertext) != WrappedDEKSize {
		return fmt.Errorf("%w: wrapped key length is invalid", ErrProviderFailed)
	}
	allZero := true
	for _, b := range w.Nonce {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return fmt.Errorf("%w: wrapped key nonce is invalid", ErrProviderFailed)
	}
	return nil
}

func honestLabelForKind(kind ProviderKind) (string, bool) {
	switch kind {
	case KindOSStore:
		return ProtectionLevelOSStore, true
	case KindPassphrase:
		return ProtectionLevelPassphrase, true
	default:
		return "", false
	}
}
