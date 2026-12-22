package vault

// Canonical, domain-separated AAD builders.
//
// All AADs are unambiguous length-prefixed byte strings:
//
//	LP(x) = u64be(len(x)) || x
//
// Version integers are encoded as raw u64be values exactly as pinned in the
// design (not length-prefixed).
//
// Secret AEAD AAD ("1API-vault-secret-v1"):
//
//	LP("1API-vault-secret-v1") || LP(credential_id) || LP(provider_id) ||
//	LP(provider_name) || LP(adapter_id) || LP(auth_scheme) ||
//	LP(provider_metadata_digest_hex) || u64be(credential_version) ||
//	LP(algorithm_id)
//
// kek_version is deliberately NOT in the secret AAD: the secret ciphertext is
// immutable across KEK rotation and backup restore (only the DEK is re-wrapped
// under a new KEK version). The DEK-wrap AAD binds kek_version:
//
//	LP("1API-vault-dek-wrap-v1") || LP(credential_id) || LP(provider_id) ||
//	u64be(credential_version) || u64be(kek_version) || LP(algorithm_id)

import (
	"encoding/binary"
	"fmt"
	"unicode/utf8"

	"1api.local/core/internal/keyprovider"
)

const (
	// SecretAADLabel is the domain-separation label for secret AEAD AAD.
	SecretAADLabel = "1API-vault-secret-v1"
	// DEKWrapAADLabel is the domain-separation label for DEK-wrap AEAD AAD.
	DEKWrapAADLabel = "1API-vault-dek-wrap-v1"

	// AlgorithmAES256GCM is the only allowed algorithm identifier in the MVP
	// closed allowlist.
	AlgorithmAES256GCM = keyprovider.AlgorithmAES256GCM

	// SecretNonceSize is the AES-256-GCM nonce size (96 bits).
	SecretNonceSize = keyprovider.NonceSize
	// SecretTagSize is the AES-256-GCM authentication tag size (128 bits).
	SecretTagSize = 16
	// DEKSize is the per-credential-version data-encryption key size (256 bits).
	DEKSize = keyprovider.KEKSize
	// WrappedDEKSize is wrapped DEK ciphertext length (32-byte DEK + 16-byte tag).
	WrappedDEKSize = keyprovider.WrappedDEKSize

	// MaxIdentifierBytes bounds credential/provider identifiers (schema 1..128).
	MaxIdentifierBytes = 128
	// MaxProviderNameBytes bounds provider_name in AAD (schema 1..128).
	MaxProviderNameBytes = 128
	// MaxAdapterIDBytes bounds adapter_id in AAD (schema 1..128).
	MaxAdapterIDBytes = 128
	// MaxAuthSchemeBytes bounds auth_scheme in AAD (schema 1..64).
	MaxAuthSchemeBytes = 64
	// MaxSecretBytes is the upper bound for a secret value (64 KiB).
	MaxSecretBytes = 64 * 1024
)

// SecretAADFields are the immutable per-credential-version fields bound into
// the secret AEAD AAD. There is intentionally no kek_version field.
type SecretAADFields struct {
	CredentialID           string
	ProviderID             string
	ProviderName           string
	AdapterID              string
	AuthScheme             string
	ProviderMetadataDigest string
	CredentialVersion      uint32
	AlgorithmID            string
}

// DEKWrapAADFields are the fields bound into the DEK-wrap AEAD AAD.
type DEKWrapAADFields struct {
	CredentialID      string
	ProviderID        string
	CredentialVersion uint32
	KekVersion        uint32
	AlgorithmID       string
}

// SecretAAD validates the fields and returns the canonical secret AEAD AAD.
// It never includes kek_version.
func SecretAAD(f SecretAADFields) ([]byte, error) {
	if err := validateBoundedText("credential_id", f.CredentialID, 1, MaxIdentifierBytes); err != nil {
		return nil, err
	}
	if err := validateBoundedText("provider_id", f.ProviderID, 1, MaxIdentifierBytes); err != nil {
		return nil, err
	}
	if err := validateBoundedText("provider_name", f.ProviderName, 1, MaxProviderNameBytes); err != nil {
		return nil, err
	}
	if err := validateBoundedText("adapter_id", f.AdapterID, 1, MaxAdapterIDBytes); err != nil {
		return nil, err
	}
	if err := validateBoundedText("auth_scheme", f.AuthScheme, 1, MaxAuthSchemeBytes); err != nil {
		return nil, err
	}
	if err := validateProviderMetadataDigest(f.ProviderMetadataDigest); err != nil {
		return nil, err
	}
	if f.CredentialVersion == 0 {
		return nil, fmt.Errorf("%w: credential version must be >= 1", ErrInvalidInput)
	}
	if err := validateAlgorithmID(f.AlgorithmID); err != nil {
		return nil, err
	}
	buf := make([]byte, 0, 256)
	buf = appendLengthPrefixed(buf, []byte(SecretAADLabel))
	for _, s := range []string{
		f.CredentialID,
		f.ProviderID,
		f.ProviderName,
		f.AdapterID,
		f.AuthScheme,
		f.ProviderMetadataDigest,
	} {
		buf = appendLengthPrefixed(buf, []byte(s))
	}
	buf = appendUint64BE(buf, uint64(f.CredentialVersion))
	buf = appendLengthPrefixed(buf, []byte(f.AlgorithmID))
	return buf, nil
}

// DEKWrapAAD validates the fields and returns the canonical DEK-wrap AEAD AAD
// (which binds credential_id, provider_id, credential version, kek_version and
// algorithm id).
func DEKWrapAAD(f DEKWrapAADFields) ([]byte, error) {
	if err := validateBoundedText("credential_id", f.CredentialID, 1, MaxIdentifierBytes); err != nil {
		return nil, err
	}
	if err := validateBoundedText("provider_id", f.ProviderID, 1, MaxIdentifierBytes); err != nil {
		return nil, err
	}
	if f.CredentialVersion == 0 {
		return nil, fmt.Errorf("%w: credential version must be >= 1", ErrInvalidInput)
	}
	if f.KekVersion == 0 {
		return nil, fmt.Errorf("%w: kek version must be >= 1", ErrInvalidInput)
	}
	if err := validateAlgorithmID(f.AlgorithmID); err != nil {
		return nil, err
	}
	buf := make([]byte, 0, 192)
	buf = appendLengthPrefixed(buf, []byte(DEKWrapAADLabel))
	buf = appendLengthPrefixed(buf, []byte(f.CredentialID))
	buf = appendLengthPrefixed(buf, []byte(f.ProviderID))
	buf = appendUint64BE(buf, uint64(f.CredentialVersion))
	buf = appendUint64BE(buf, uint64(f.KekVersion))
	buf = appendLengthPrefixed(buf, []byte(f.AlgorithmID))
	return buf, nil
}

func appendLengthPrefixed(dst, field []byte) []byte {
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(field)))
	dst = append(dst, lenBuf[:]...)
	return append(dst, field...)
}

func appendUint64BE(dst []byte, v uint64) []byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	return append(dst, buf[:]...)
}

func validateAlgorithmID(id string) error {
	if id != AlgorithmAES256GCM {
		return fmt.Errorf("%w: algorithm id is not in the closed allowlist", ErrInvalidInput)
	}
	return nil
}

func validateProviderMetadataDigest(hexDigest string) error {
	if len(hexDigest) != 64 {
		return fmt.Errorf("%w: provider_metadata_digest length is invalid", ErrInvalidInput)
	}
	for i := 0; i < len(hexDigest); i++ {
		c := hexDigest[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return fmt.Errorf("%w: provider_metadata_digest is not lowercase hex", ErrInvalidInput)
	}
	return nil
}

// validateBoundedText validates UTF-8, length bounds and rejects ASCII control
// characters (including NUL and newlines). Error messages include only the
// field name.
func validateBoundedText(fieldName, value string, minBytes, maxBytes int) error {
	if !utf8.ValidString(value) {
		return fmt.Errorf("%w: %s is not valid UTF-8", ErrInvalidInput, fieldName)
	}
	if len(value) < minBytes || len(value) > maxBytes {
		return fmt.Errorf("%w: %s length is invalid", ErrInvalidInput, fieldName)
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c < 0x20 || c == 0x7f {
			return fmt.Errorf("%w: %s contains a control character", ErrInvalidInput, fieldName)
		}
	}
	return nil
}

func validateBoundedSecret(secret []byte) error {
	if len(secret) == 0 {
		return fmt.Errorf("%w: secret is empty", ErrInvalidInput)
	}
	if len(secret) > MaxSecretBytes {
		return fmt.Errorf("%w: secret is too large", ErrInvalidInput)
	}
	return nil
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return false
	}
	return true
}
