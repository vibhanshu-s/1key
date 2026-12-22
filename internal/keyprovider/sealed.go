package keyprovider

// Passphrase-sealed files (1Key backups) and rewrapping of the vault key for
// a new passphrase.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"

	"golang.org/x/crypto/argon2"
)

type sealedHeader struct {
	Format string         `json:"format"`
	KDF    string         `json:"kdf"`
	Params Argon2idParams `json:"params"`
	Salt   []byte         `json:"salt"`
	Nonce  []byte         `json:"nonce"`
}

const maxSealedHeader = 1024

// SealWithPassphrase encrypts plain so only passphrase opens it. The result
// is one line of public parameters, all authenticated, then the ciphertext.
func SealWithPassphrase(passphrase []byte, format string, plain []byte) ([]byte, error) {
	if len(passphrase) == 0 || format == "" {
		return nil, ErrInvalidInput
	}
	h := sealedHeader{Format: format, KDF: passphraseKDFArgon2id, Params: DefaultArgon2idParams, Salt: make([]byte, passphraseSaltSize), Nonce: make([]byte, NonceSize)}
	if _, err := rand.Read(h.Salt); err != nil {
		return nil, ErrProviderFailed
	}
	if _, err := rand.Read(h.Nonce); err != nil {
		return nil, ErrProviderFailed
	}
	line, err := json.Marshal(h)
	if err != nil {
		return nil, ErrProviderFailed
	}
	key := argon2.IDKey(passphrase, h.Salt, h.Params.Time, h.Params.MemoryKiB, h.Params.Threads, KEKSize)
	defer wipe(key)
	ct, err := gcmSeal(key, [NonceSize]byte(h.Nonce), plain, line)
	if err != nil {
		return nil, ErrProviderFailed
	}
	return append(append(line, '\n'), ct...), nil
}

// OpenWithPassphrase reverses SealWithPassphrase. ErrInvalidInput means data
// is not such a file; ErrProviderDenied a wrong passphrase or a changed file.
// Only the parameters used for sealing are accepted, so a hostile file cannot
// make opening it expensive.
func OpenWithPassphrase(passphrase []byte, format string, data []byte) ([]byte, error) {
	i := bytes.IndexByte(data[:min(len(data), maxSealedHeader)], '\n')
	if i < 0 {
		return nil, ErrInvalidInput
	}
	line, ct := data[:i], data[i+1:]
	var h sealedHeader
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if dec.Decode(&h) != nil || h.Format != format || h.KDF != passphraseKDFArgon2id || h.Params != DefaultArgon2idParams ||
		len(h.Salt) != passphraseSaltSize || len(h.Nonce) != NonceSize {
		return nil, ErrInvalidInput
	}
	if len(passphrase) == 0 {
		return nil, ErrProviderDenied
	}
	key := argon2.IDKey(passphrase, h.Salt, h.Params.Time, h.Params.MemoryKiB, h.Params.Threads, KEKSize)
	defer wipe(key)
	plain, err := gcmOpen(key, [NonceSize]byte(h.Nonce), ct, line)
	if err != nil {
		return nil, ErrProviderDenied
	}
	return plain, nil
}

// IsPassphraseItem reports whether data has the form of a key item. It does
// not tell whether any passphrase opens it.
func IsPassphraseItem(data []byte) bool {
	var i passphraseItem
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(&i) == nil && i.KDF == passphraseKDFArgon2id && validParams(i.Params) && i.Salt != "" && i.Nonce != "" && i.Ciphertext != ""
}

// RewrapItem returns the key item of kekVersion wrapped for a new passphrase,
// after checking that the new passphrase opens it. Nothing is written.
func (p *PassphraseProvider) RewrapItem(ctx context.Context, kekVersion uint32, passphrase []byte) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, ErrInvalidInput
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	kek, err := p.kek(ctx, kekVersion)
	if err != nil {
		return nil, err
	}
	q := &PassphraseProvider{keysDir: p.keysDir, passphrase: passphrase, keks: map[uint32][]byte{}}
	data, err := q.sealItem(kekVersion, kek)
	if err != nil {
		return nil, err
	}
	again, err := q.openItem(kekVersion, data)
	if err != nil {
		return nil, err
	}
	defer wipe(again)
	if !bytes.Equal(again, kek) {
		return nil, ErrProviderFailed
	}
	return data, nil
}
