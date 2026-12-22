package audit

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"fmt"
)

// Key derivation constants. The labels are part of the file format: with
// other labels, existing logs could not be opened.
const (
	// RootKeySize is the size in bytes of the CSPRNG audit ROOT secret.
	RootKeySize = 32
	// AuditRootHKDFSalt is the fixed ASCII HKDF-SHA-256 extract salt used for
	// all audit ROOT derivations (exact bytes; vector-tested).
	AuditRootHKDFSalt = "1API/audit/root-hkdf-salt-v1"
	// SigningKeyLabelPrefix is the HKDF info label prefix for audit signing
	// key seeds. The full label is prefix + decimal key version.
	SigningKeyLabelPrefix = "1API/audit/signing/Ed25519/key-v"
	// AlgorithmAES256GCM is the algorithm id for wrapped-ROOT/export AEAD.
	AlgorithmAES256GCM = "AES-256-GCM"
	// KeyPurposeSigning is the audit_keys purpose for Ed25519 signing keys.
	KeyPurposeSigning = "audit_signing"
)

// SigningKeyInfoLabel returns the distinct HKDF info label binding purpose,
// algorithm and key version for an audit signing key:
//
//	1API/audit/signing/Ed25519/key-v<N>
func SigningKeyInfoLabel(keyVersion uint64) (string, error) {
	if keyVersion == 0 {
		return "", fmt.Errorf("%w: key version must be >= 1", ErrKeyMetadata)
	}
	return SigningKeyLabelPrefix + uitoa(keyVersion), nil
}

func uitoa(v uint64) string {
	// Local decimal conversion avoids formatting surprises and keeps labels
	// exact ASCII digits without signs or separators.
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}

// hkdfSHA256 is a thin wrapper over stdlib crypto/hkdf with RFC 5869 length
// validation. It never includes key material in errors.
func hkdfSHA256(secret, salt, info []byte, length int) ([]byte, error) {
	if length < 1 || length > 255*sha256.Size {
		return nil, fmt.Errorf("%w: hkdf output length is invalid", ErrInvalidInput)
	}
	out, err := hkdf.Key(sha256.New, secret, salt, string(info), length)
	if err != nil {
		return nil, fmt.Errorf("%w: hkdf derivation failed", ErrInvalidInput)
	}
	return out, nil
}

func validateRootAndVersion(root []byte, keyVersion uint64) error {
	if len(root) != RootKeySize {
		return fmt.Errorf("%w: audit root must be %d bytes", ErrInvalidInput, RootKeySize)
	}
	if keyVersion == 0 {
		return fmt.Errorf("%w: key version must be >= 1", ErrKeyMetadata)
	}
	return nil
}

// DeriveSigningSeed derives the 32-byte Ed25519 seed for key version N from
// the audit ROOT with HKDF-SHA-256 and info label
// 1API/audit/signing/Ed25519/key-v<N>. The returned slice is key material;
// callers must keep it out of strings/logs/errors and zeroize best-effort.
func DeriveSigningSeed(root []byte, keyVersion uint64) ([]byte, error) {
	if err := validateRootAndVersion(root, keyVersion); err != nil {
		return nil, err
	}
	label, err := SigningKeyInfoLabel(keyVersion)
	if err != nil {
		return nil, err
	}
	return hkdfSHA256(root, []byte(AuditRootHKDFSalt), []byte(label), ed25519.SeedSize)
}

// DeriveSigningKey derives the Ed25519 private key for key version N from the
// audit ROOT. Derived keys are held only in memory and never persisted.
func DeriveSigningKey(root []byte, keyVersion uint64) (ed25519.PrivateKey, error) {
	seed, err := DeriveSigningSeed(root, keyVersion)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(seed)
	return ed25519KeyFromSeed(seed)
}

// ed25519KeyFromSeed constructs an Ed25519 private key from a 32-byte seed.
// It is separated for RFC 8032 vector testing.
func ed25519KeyFromSeed(seed []byte) (ed25519.PrivateKey, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%w: ed25519 seed length is invalid", ErrInvalidInput)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
