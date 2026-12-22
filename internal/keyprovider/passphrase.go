package keyprovider

// The KEK, encrypted with a key made from the passphrase (Argon2id).

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/crypto/argon2"
)

const (
	passphraseItemFormat  = "1key.vault-kek.v1"
	passphraseKDFArgon2id = "argon2id"
	passphraseSaltSize    = 16
	maxPassphraseItemSize = 4096

	// Argon2id parameters pinned for new items. Unlock refuses items whose
	// parameters are below these minimums or above sane upper bounds (a
	// tampered item cannot force a huge allocation).
	argon2MinMemoryKiB = 64 * 1024
	argon2MaxMemoryKiB = 1024 * 1024
	argon2MinTime      = 3
	argon2MaxTime      = 16
	argon2MaxThreads   = 16
)

// Argon2idParams are the Argon2id cost parameters recorded in a KEK item.
type Argon2idParams struct {
	MemoryKiB uint32 `json:"m"`
	Time      uint32 `json:"t"`
	Threads   uint8  `json:"p"`
}

// DefaultArgon2idParams are the parameters used for newly created KEK items.
var DefaultArgon2idParams = Argon2idParams{MemoryKiB: argon2MinMemoryKiB, Time: argon2MinTime, Threads: 4}

type passphraseItem struct {
	Format     string         `json:"format"`
	KekVersion uint32         `json:"kek_version"`
	KDF        string         `json:"kdf"`
	Params     Argon2idParams `json:"params"`
	Salt       string         `json:"salt"`
	Nonce      string         `json:"nonce"`
	Ciphertext string         `json:"ciphertext"`
}

// PassphraseProvider is the passphrase-mode vault KEK provider.
type PassphraseProvider struct {
	mu         sync.Mutex
	keysDir    string
	passphrase []byte
	keks       map[uint32][]byte
	closed     bool
}

var _ KEKProvider = (*PassphraseProvider)(nil)

// NewPassphraseProvider validates opts (Kind must be KindPassphrase) and
// returns a provider. The passphrase bytes are copied; the caller should wipe
// its own copy.
func NewPassphraseProvider(opts ProviderOptions) (*PassphraseProvider, error) {
	if opts.Kind != KindPassphrase {
		return nil, fmt.Errorf("%w: passphrase provider requires kind %q", ErrInvalidInput, KindPassphrase)
	}
	if err := ValidateProviderOptions(opts); err != nil {
		return nil, err
	}
	return &PassphraseProvider{
		keysDir:    filepath.Join(opts.DataDir, "keys"),
		passphrase: append([]byte(nil), opts.UnlockMaterial...),
		keks:       make(map[uint32][]byte),
	}, nil
}

func (p *PassphraseProvider) itemPath(v uint32) string {
	return filepath.Join(p.keysDir, fmt.Sprintf("vault-kek-v%d.json", v))
}

func passphraseInfo() ProviderInfo {
	return ProviderInfo{Kind: KindPassphrase, ProtectionLevel: ProtectionLevelPassphrase, AlgorithmID: AlgorithmAES256GCM}
}

func passphraseKEKInfo(v uint32) KEKInfo {
	return KEKInfo{Kind: KindPassphrase, ProtectionLevel: ProtectionLevelPassphrase, KekVersion: v, AlgorithmID: AlgorithmAES256GCM}
}

// Probe returns the honest provider label.
func (p *PassphraseProvider) Probe(ctx context.Context) (ProviderInfo, error) {
	if p == nil {
		return ProviderInfo{}, ErrProviderUnavailable
	}
	if ctx != nil && ctx.Err() != nil {
		return ProviderInfo{}, ErrProviderUnavailable
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return ProviderInfo{}, ErrProviderLocked
	}
	return passphraseInfo(), nil
}

func (p *PassphraseProvider) usable(ctx context.Context) error {
	if ctx != nil && ctx.Err() != nil {
		return ErrProviderUnavailable
	}
	if p.closed || len(p.passphrase) == 0 {
		return ErrProviderLocked
	}
	return nil
}

func validParams(params Argon2idParams) bool {
	return params.MemoryKiB >= argon2MinMemoryKiB && params.MemoryKiB <= argon2MaxMemoryKiB &&
		params.Time >= argon2MinTime && params.Time <= argon2MaxTime &&
		params.Threads >= 1 && params.Threads <= argon2MaxThreads
}

func (p *PassphraseProvider) deriveWrapKey(salt []byte, params Argon2idParams) ([]byte, error) {
	if !validParams(params) || len(salt) != passphraseSaltSize {
		return nil, ErrProviderFailed
	}
	return argon2.IDKey(p.passphrase, salt, params.Time, params.MemoryKiB, params.Threads, KEKSize), nil
}

func itemAAD(v uint32, params Argon2idParams) []byte {
	return []byte(fmt.Sprintf("%s|v=%d|kdf=%s|m=%d|t=%d|p=%d", passphraseItemFormat, v, passphraseKDFArgon2id, params.MemoryKiB, params.Time, params.Threads))
}

func (p *PassphraseProvider) ensureKeysDir() error {
	info, err := os.Lstat(p.keysDir)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return ErrProviderFailed
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return ErrProviderFailed
	}
	if err := os.Mkdir(p.keysDir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return ErrProviderUnavailable
	}
	return nil
}

func (p *PassphraseProvider) storeNewKEK(v uint32, replace bool) (KEKInfo, error) {
	if v == 0 {
		return KEKInfo{}, ErrInvalidInput
	}
	if err := p.ensureKeysDir(); err != nil {
		return KEKInfo{}, err
	}
	path := p.itemPath(v)
	if _, err := os.Lstat(path); err == nil {
		if !replace {
			return KEKInfo{}, ErrKEKAlreadyExists
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return KEKInfo{}, ErrProviderFailed
	}
	kek := make([]byte, KEKSize)
	if _, err := io.ReadFull(rand.Reader, kek); err != nil {
		return KEKInfo{}, ErrProviderFailed
	}
	data, err := p.sealItem(v, kek)
	if err != nil {
		wipe(kek)
		return KEKInfo{}, err
	}
	if err := writeItemAtomic(p.keysDir, path, data, replace); err != nil {
		wipe(kek)
		return KEKInfo{}, err
	}
	if old, ok := p.keks[v]; ok {
		wipe(old)
	}
	p.keks[v] = kek
	return passphraseKEKInfo(v), nil
}

// sealItem wraps kek for the provider's passphrase, with a new salt.
func (p *PassphraseProvider) sealItem(v uint32, kek []byte) ([]byte, error) {
	salt := make([]byte, passphraseSaltSize)
	var nonce [NonceSize]byte
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, ErrProviderFailed
	}
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, ErrProviderFailed
	}
	params := DefaultArgon2idParams
	wk, err := p.deriveWrapKey(salt, params)
	if err != nil {
		return nil, err
	}
	ct, err := gcmSeal(wk, nonce, kek, itemAAD(v, params))
	wipe(wk)
	if err != nil {
		return nil, ErrProviderFailed
	}
	data, err := json.Marshal(passphraseItem{
		Format: passphraseItemFormat, KekVersion: v, KDF: passphraseKDFArgon2id, Params: params,
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Nonce:      base64.StdEncoding.EncodeToString(nonce[:]),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	})
	if err != nil {
		return nil, ErrProviderFailed
	}
	return data, nil
}

func writeItemAtomic(dir, path string, data []byte, replace bool) error {
	if !replace {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				return ErrKEKAlreadyExists
			}
			return ErrProviderUnavailable
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			_ = os.Remove(path)
			return ErrProviderFailed
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			_ = os.Remove(path)
			return ErrProviderFailed
		}
		if err := f.Close(); err != nil {
			_ = os.Remove(path)
			return ErrProviderFailed
		}
		return nil
	}
	tmp, err := os.CreateTemp(dir, ".vault-kek-*.tmp")
	if err != nil {
		return ErrProviderUnavailable
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return ErrProviderFailed
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return ErrProviderFailed
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return ErrProviderFailed
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return ErrProviderFailed
	}
	return nil
}

// CreateKEK generates and stores a new wrapped KEK item for kekVersion.
func (p *PassphraseProvider) CreateKEK(ctx context.Context, kekVersion uint32) (KEKInfo, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.usable(ctx); err != nil {
		return KEKInfo{}, err
	}
	return p.storeNewKEK(kekVersion, false)
}

// ReplaceKEK generates a fresh KEK at kekVersion (explicit replace only).
func (p *PassphraseProvider) ReplaceKEK(ctx context.Context, kekVersion uint32, replaceExisting bool) (KEKInfo, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.usable(ctx); err != nil {
		return KEKInfo{}, err
	}
	return p.storeNewKEK(kekVersion, replaceExisting)
}

// Unlock loads and unwraps the KEK item for kekVersion. A wrong passphrase or
// tampered item fails closed with ErrProviderDenied.
func (p *PassphraseProvider) Unlock(ctx context.Context, kekVersion uint32) (KEKInfo, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.usable(ctx); err != nil {
		return KEKInfo{}, err
	}
	if kekVersion == 0 {
		return KEKInfo{}, ErrInvalidInput
	}
	if _, ok := p.keks[kekVersion]; ok {
		return passphraseKEKInfo(kekVersion), nil
	}
	path := p.itemPath(kekVersion)
	st, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return KEKInfo{}, ErrProviderNotFound
		}
		return KEKInfo{}, ErrProviderFailed
	}
	if !st.Mode().IsRegular() || st.Size() > maxPassphraseItemSize {
		return KEKInfo{}, ErrProviderFailed
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return KEKInfo{}, ErrProviderFailed
	}
	kek, err := p.openItem(kekVersion, data)
	if err != nil {
		return KEKInfo{}, err
	}
	p.keks[kekVersion] = kek
	return passphraseKEKInfo(kekVersion), nil
}

func (p *PassphraseProvider) openItem(kekVersion uint32, data []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var item passphraseItem
	if err := dec.Decode(&item); err != nil {
		return nil, ErrProviderFailed
	}
	if item.Format != passphraseItemFormat || item.KDF != passphraseKDFArgon2id || item.KekVersion != kekVersion || !validParams(item.Params) {
		return nil, ErrProviderFailed
	}
	salt, err1 := base64.StdEncoding.DecodeString(item.Salt)
	nonceB, err2 := base64.StdEncoding.DecodeString(item.Nonce)
	ct, err3 := base64.StdEncoding.DecodeString(item.Ciphertext)
	if err1 != nil || err2 != nil || err3 != nil || len(salt) != passphraseSaltSize || len(nonceB) != NonceSize || len(ct) != KEKSize+16 {
		return nil, ErrProviderFailed
	}
	var nonce [NonceSize]byte
	copy(nonce[:], nonceB)
	wk, err := p.deriveWrapKey(salt, item.Params)
	if err != nil {
		return nil, err
	}
	kek, err := gcmOpen(wk, nonce, ct, itemAAD(kekVersion, item.Params))
	wipe(wk)
	if err != nil || len(kek) != KEKSize {
		return nil, ErrProviderDenied
	}
	return kek, nil
}

func (p *PassphraseProvider) kek(ctx context.Context, v uint32) ([]byte, error) {
	if err := p.usable(ctx); err != nil {
		return nil, err
	}
	k, ok := p.keks[v]
	if !ok {
		return nil, ErrProviderLocked
	}
	return k, nil
}

// WrapDEK wraps a 32-byte DEK under the unlocked KEK for kekVersion.
func (p *PassphraseProvider) WrapDEK(ctx context.Context, kekVersion uint32, plaintextDEK, aad []byte) (WrappedKey, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	k, err := p.kek(ctx, kekVersion)
	if err != nil {
		return WrappedKey{}, err
	}
	if len(plaintextDEK) != KEKSize {
		return WrappedKey{}, ErrInvalidInput
	}
	var nonce [NonceSize]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return WrappedKey{}, ErrProviderFailed
	}
	ct, err := gcmSeal(k, nonce, plaintextDEK, aad)
	if err != nil {
		return WrappedKey{}, ErrProviderFailed
	}
	return WrappedKey{AlgorithmID: AlgorithmAES256GCM, Nonce: nonce, Ciphertext: ct}, nil
}

// UnwrapDEK authenticates and unwraps a wrapped DEK.
func (p *PassphraseProvider) UnwrapDEK(ctx context.Context, kekVersion uint32, wrapped WrappedKey, aad []byte) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	k, err := p.kek(ctx, kekVersion)
	if err != nil {
		return nil, err
	}
	if err := ValidateWrappedKey(wrapped); err != nil {
		return nil, err
	}
	dek, err := gcmOpen(k, wrapped.Nonce, wrapped.Ciphertext, aad)
	if err != nil {
		return nil, ErrProviderFailed
	}
	return dek, nil
}

// DeleteKEK removes the item for kekVersion and forgets the in-memory KEK.
func (p *PassphraseProvider) DeleteKEK(ctx context.Context, kekVersion uint32) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.usable(ctx); err != nil {
		return err
	}
	if k, ok := p.keks[kekVersion]; ok {
		wipe(k)
		delete(p.keks, kekVersion)
	}
	if err := os.Remove(p.itemPath(kekVersion)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrProviderNotFound
		}
		return ErrProviderFailed
	}
	return nil
}

// Close wipes the passphrase copy and all unlocked KEKs (best effort).
func (p *PassphraseProvider) Close() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	wipe(p.passphrase)
	p.passphrase = nil
	for v, k := range p.keks {
		wipe(k)
		delete(p.keks, v)
	}
	return nil
}

func gcmSeal(key []byte, nonce [NonceSize]byte, plaintext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return g.Seal(nil, nonce[:], plaintext, aad), nil
}

func gcmOpen(key []byte, nonce [NonceSize]byte, ct, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return g.Open(nil, nonce[:], ct, aad)
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
