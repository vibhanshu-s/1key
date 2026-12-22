package audit

import (
	"fmt"

	"golang.org/x/crypto/argon2"
)

// Argon2idKDF is the production PassphraseKDF implementation using the vetted
// golang.org/x/crypto/argon2 IDKey function (Argon2id, Argon2 version 0x13 =
// 19). Parameters
// are validated against the design minimums before any key derivation:
// memory >= 65536 KiB (>=64 MiB), time >= 3, parallelism >= 1, salt >= 16 B.
// No fallback KDF exists.
type Argon2idKDF struct{}

// NewArgon2idKDF returns the production Argon2id PassphraseKDF.
func NewArgon2idKDF() *Argon2idKDF {
	return &Argon2idKDF{}
}

// Algorithm returns the canonical KDF algorithm id stored in the wrapped-ROOT
// header.
func (Argon2idKDF) Algorithm() string { return Argon2idAlgorithm }

// Version returns the Argon2 version stored in the wrapped-ROOT header
// (0x13 = 19).
func (Argon2idKDF) Version() uint32 { return Argon2idVersionValue }

// DeriveKey derives a 32-byte AES-256-GCM wrapping key from the passphrase and
// salt with Argon2id. Invalid parameters and inputs fail closed with a static
// typed error that never includes passphrase/salt/key material.
func (Argon2idKDF) DeriveKey(passphrase, salt []byte, params Argon2idParams) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, fmt.Errorf("%w: passphrase is required", ErrProviderFailed)
	}
	if len(salt) < wrappedRootSaltSize || len(salt) > 4096 {
		return nil, fmt.Errorf("%w: argon2id salt length is invalid", ErrProviderFailed)
	}
	if params.MemoryKiB < Argon2idMinMemoryKiB || params.MemoryKiB > Argon2idMaxMemoryKiB {
		return nil, fmt.Errorf("%w: argon2id memory parameter is invalid", ErrProviderFailed)
	}
	if params.Time < Argon2idMinTime || params.Time > Argon2idMaxTime {
		return nil, fmt.Errorf("%w: argon2id time parameter is invalid", ErrProviderFailed)
	}
	if params.Parallelism < 1 || params.Parallelism > Argon2idMaxParallelism {
		return nil, fmt.Errorf("%w: argon2id parallelism parameter is invalid", ErrProviderFailed)
	}
	// argon2.IDKey implements Argon2id version 0x13 (19) with a 32-byte
	// output; the header records ID "Argon2id", version 19 and these params.
	return argon2.IDKey(passphrase, salt, params.Time, params.MemoryKiB, params.Parallelism, 32), nil
}
