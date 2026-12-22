package vault

// Vault envelope cryptography.
//
// Secret encryption uses AES-256-GCM with a fresh 32-byte CSPRNG DEK per
// credential version and a fresh random 96-bit nonce per sealing operation.
// DEK wrapping is performed by the selected KEK provider (WrapDEK/UnwrapDEK)
// with AES-256-GCM; the vault never sees KEK bytes. Only Go standard-library
// vetted primitives are used.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"sync"

	"1api.local/core/internal/redaction"
)

// generateRandomBytes reads n bytes from r (crypto/rand.Reader in production)
// and fails closed with a static error on any random-source failure.
func generateRandomBytes(n int, r io.Reader) ([]byte, error) {
	if n <= 0 {
		return nil, fmt.Errorf("%w: invalid random length", ErrCryptoFailed)
	}
	if r == nil {
		r = rand.Reader
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		redaction.Wipe(b)
		return nil, fmt.Errorf("%w: random source failed", ErrCryptoFailed)
	}
	return b, nil
}

// generateDEK creates a fresh 32-byte CSPRNG data-encryption key. The caller
// owns the returned slice and must wipe it best effort after use.
func generateDEK() ([]byte, error) {
	return generateRandomBytes(DEKSize, rand.Reader)
}

func generateSecretNonceFrom(r io.Reader) ([SecretNonceSize]byte, error) {
	var nonce [SecretNonceSize]byte
	if r == nil {
		r = rand.Reader
	}
	if _, err := io.ReadFull(r, nonce[:]); err != nil {
		for i := range nonce {
			nonce[i] = 0
		}
		return nonce, fmt.Errorf("%w: random nonce failed", ErrCryptoFailed)
	}
	if allZero(nonce[:]) {
		return nonce, fmt.Errorf("%w: zero nonce rejected", ErrCryptoFailed)
	}
	return nonce, nil
}

// sealSecretWithRand encrypts plaintext under dek with AES-256-GCM using a
// fresh random 96-bit nonce from r and the supplied canonical AAD. The caller
// retains ownership of dek and plaintext; the returned ciphertext is newly
// allocated (len(plaintext)+16).
func sealSecretWithRand(dek, plaintext, aad []byte, r io.Reader) ([SecretNonceSize]byte, []byte, error) {
	var zero [SecretNonceSize]byte
	if len(dek) != DEKSize {
		return zero, nil, fmt.Errorf("%w: DEK length is invalid", ErrCryptoFailed)
	}
	if err := validateBoundedSecret(plaintext); err != nil {
		return zero, nil, err
	}
	if len(aad) == 0 {
		return zero, nil, fmt.Errorf("%w: AAD is required", ErrInvalidInput)
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		return zero, nil, fmt.Errorf("%w: cipher initialization failed", ErrCryptoFailed)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return zero, nil, fmt.Errorf("%w: AEAD initialization failed", ErrCryptoFailed)
	}
	nonce, err := generateSecretNonceFrom(r)
	if err != nil {
		return zero, nil, err
	}
	// gcm.Seal appends to a nil slice, returning a newly allocated ciphertext.
	ciphertext := gcm.Seal(nil, nonce[:], plaintext, aad)
	return nonce, ciphertext, nil
}

// openSecret authenticates and decrypts ciphertext under dek with AES-256-GCM
// and aad. Structural envelope problems return ErrCiphertextInvalid; AEAD
// authentication failure returns ErrDecryptFailed. No plaintext is returned on
// any error.
func openSecret(dek, nonce, ciphertext, aad []byte) ([]byte, error) {
	if len(dek) != DEKSize {
		return nil, fmt.Errorf("%w: DEK length is invalid", ErrCiphertextInvalid)
	}
	if len(nonce) != SecretNonceSize {
		return nil, fmt.Errorf("%w: nonce length is invalid", ErrCiphertextInvalid)
	}
	if len(ciphertext) < SecretTagSize+1 {
		return nil, fmt.Errorf("%w: ciphertext is too short", ErrCiphertextInvalid)
	}
	if len(aad) == 0 {
		return nil, fmt.Errorf("%w: AAD is required", ErrCiphertextInvalid)
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, fmt.Errorf("%w: cipher initialization failed", ErrCiphertextInvalid)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("%w: AEAD initialization failed", ErrCiphertextInvalid)
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("%w: AEAD authentication failed", ErrDecryptFailed)
	}
	if len(plaintext) == 0 {
		redaction.Wipe(plaintext)
		return nil, fmt.Errorf("%w: plaintext is empty", ErrCiphertextInvalid)
	}
	return plaintext, nil
}

func ciphertextSHA256(ciphertext []byte) [32]byte {
	return sha256.Sum256(ciphertext)
}

// wipeBytes best-effort zeroes secret/key buffers via redaction.Wipe. Go
// cannot guarantee compiler-resistant zeroization.
func wipeBytes(b []byte) {
	redaction.Wipe(b)
}

func constantTimeEqual32(a, b []byte) bool {
	if len(a) != 32 || len(b) != 32 {
		return false
	}
	return subtle.ConstantTimeCompare(a, b) == 1
}

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

// generateCredentialID returns a non-secret credential identifier of the form
// "cred-" + 32 lowercase hex characters (128 bits from crypto/rand).
func generateCredentialID() (string, error) {
	b, err := generateRandomBytes(16, rand.Reader)
	if err != nil {
		return "", err
	}
	return "cred-" + hex.EncodeToString(b), nil
}

// CredentialUse is a single-use scoped plaintext handle returned by
// decrypt-for-use. The secret bytes are unexported; callers can only use them
// through Use(fn) or release them with Release(). The plaintext buffer is
// wiped best effort after Use returns, panics or on Release; Go strings and GC
// copies cannot be guaranteed wiped. The secret is never
// included in metadata, errors, formatting or audit details.
//
// deliberately has no wall-clock ExpiresAt field: the handle is
// single-use and atomically detached/released before the Use callback runs,
// so it cannot be used twice regardless of elapsed time, and the Core has no
// request-lifetime clock. Request-scoped TTL/expiry policy belongs to the
// neutral scoped-handle wrapper.
type CredentialUse struct {
	secret            []byte
	credentialID      string
	credentialVersion uint32
	providerID        string
	providerName      string
	adapterID         string
	authScheme        string
	algorithmID       string
	providerDigest    string

	mu       sync.Mutex
	released bool
}

// String, GoString and Format redact the handle so formatting with %v, %+v,
// %#v, %s, %q and similar verbs can never print secret bytes.
func (u *CredentialUse) String() string   { return "[REDACTED:CredentialUse]" }
func (u *CredentialUse) GoString() string { return "[REDACTED:CredentialUse]" }

// Format implements fmt.Formatter and emits only the fixed redacted marker.
func (u *CredentialUse) Format(f fmt.State, verb rune) {
	_, _ = io.WriteString(f, u.String())
}

// CredentialUseMetadata is the non-secret metadata of a CredentialUse.
type CredentialUseMetadata struct {
	CredentialID      string
	CredentialVersion uint32
	ProviderID        string
	ProviderName      string
	AdapterID         string
	AuthScheme        string
	AlgorithmID       string
}

// Metadata returns the non-secret metadata bound to the handle (never secret
// bytes).
func (u *CredentialUse) Metadata() CredentialUseMetadata {
	if u == nil {
		return CredentialUseMetadata{}
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	return CredentialUseMetadata{
		CredentialID:      u.credentialID,
		CredentialVersion: u.credentialVersion,
		ProviderID:        u.providerID,
		ProviderName:      u.providerName,
		AdapterID:         u.adapterID,
		AuthScheme:        u.authScheme,
		AlgorithmID:       u.algorithmID,
	}
}

// Use invokes fn with the plaintext secret bytes for the duration of a single
// request and wipes the buffer best effort afterwards, regardless of fn's
// error or a panic (the panic then propagates). Under the handle mutex it
// verifies the handle is unused, detaches the buffer, clears the field and
// marks the handle released before unlocking, so concurrent Use/Release
// callers fail closed with ErrVaultLocked and never observe the buffer. A
// handle can be used at most once; subsequent calls and calls after Release
// fail closed with ErrVaultLocked.
func (u *CredentialUse) Use(fn func(secret []byte) error) error {
	if u == nil {
		return fmt.Errorf("%w: credential use handle is nil", ErrVaultLocked)
	}
	if fn == nil {
		return fmt.Errorf("%w: use callback is required", ErrInvalidInput)
	}
	u.mu.Lock()
	if u.released || len(u.secret) == 0 {
		u.mu.Unlock()
		return fmt.Errorf("%w: credential use handle already released", ErrVaultLocked)
	}
	buf := u.secret
	u.secret = nil
	u.released = true
	u.mu.Unlock()

	// Deferred wipe runs on normal return and while unwinding a callback panic.
	defer redaction.Wipe(buf)
	return fn(buf)
}

// Release wipes the plaintext buffer best effort. It is idempotent. Calling
// Release while a Use callback is in flight is safe: the handle is already
// marked released, so Release does not touch the detached callback buffer; the
// callback's deferred wipe handles it when the callback returns or panics.
func (u *CredentialUse) Release() {
	if u == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.released {
		return
	}
	redaction.Wipe(u.secret)
	u.secret = nil
	u.released = true
}

// SealedFor reports whether the secret was encrypted for exactly rec. It uses
// only the values that were authenticated when this secret was decrypted.
func (u *CredentialUse) SealedFor(rec ProviderRecord) bool {
	return u != nil && sealedFor(rec, u.providerID, u.providerName, u.adapterID, u.authScheme, u.providerDigest)
}

func sealedFor(rec ProviderRecord, id, name, adapter, scheme, digest string) bool {
	r, want, err := validateProviderRecord(rec)
	return err == nil && r.ProviderID == id && r.ProviderName == name && r.AdapterID == adapter && r.AuthScheme == scheme && want == digest
}
