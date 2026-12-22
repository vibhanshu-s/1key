package audit

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Smallest and default Argon2id settings.
const (
	Argon2idAlgorithm         = "Argon2id"
	Argon2idVersionValue      = uint32(19) // Argon2 v=0x13
	Argon2idMinMemoryKiB      = uint32(65536)
	Argon2idMinTime           = uint32(3)
	Argon2idMaxMemoryKiB      = uint32(1 << 20) // 1 GiB bound on untrusted item params
	Argon2idMaxTime           = uint32(100)
	Argon2idMaxParallelism    = uint8(64)
	wrappedRootFormatVersion  = 1
	wrappedRootSaltSize       = 16
	wrappedRootNonceSize      = 12
	wrappedRootCiphertextSize = RootKeySize + 16
	maxWrappedRootItemBytes   = 16 * 1024
)

// Argon2idParams are the canonical passphrase KDF parameters stored in the
// wrapped-ROOT item.
type Argon2idParams struct {
	MemoryKiB   uint32 `json:"memory_kib"`
	Time        uint32 `json:"time"`
	Parallelism uint8  `json:"parallelism"`
}

// PassphraseKDF is the Argon2id passphrase KDF contract used by
// PassphraseRootProvider. Production code uses Argon2idKDF (NewArgon2idKDF),
// backed by golang.org/x/crypto/argon2 with version 19 and minimum parameters
// memory >= 65536 KiB, time >= 3, parallelism >= 1. No fallback KDF is allowed.
// The unexported newPassphraseRootProviderWithKDF hook exists only so
// in-package format/tamper tests can inject a deterministic non-production
// stand-in; it is not exported and not a fallback.
type PassphraseKDF interface {
	Algorithm() string
	Version() uint32
	DeriveKey(passphrase, salt []byte, params Argon2idParams) ([]byte, error)
}

type wrappedRootKDF struct {
	ID          string `json:"id"`
	Version     uint32 `json:"version"`
	Salt        []byte `json:"salt"`
	MemoryKiB   uint32 `json:"memory_kib"`
	Time        uint32 `json:"time"`
	Parallelism uint8  `json:"parallelism"`
}

// wrappedRootHeader is the canonical AEAD AAD header:
// format_version, item_purpose, root_lineage, algorithm_id and KDF parameters
// including salt. Accepted metadata-only residual: created_at (and the fixed
// provider_kind/protection_level constants) are outside the AAD; created_at is
// validated as canonical UTC RFC3339Nano on read, and altering it to another
// valid timestamp only changes non-secret metadata (it cannot alter ROOT,
// lineage, algorithm, KDF parameters, nonce or ciphertext authentication).
// provider_kind/protection_level are fixed passphrase constants validated on
// read. Binding created_at into the AAD would be a format/design change.
type wrappedRootHeader struct {
	FormatVersion int            `json:"format_version"`
	ItemPurpose   string         `json:"item_purpose"`
	RootLineage   string         `json:"root_lineage"`
	AlgorithmID   string         `json:"algorithm_id"`
	KDF           wrappedRootKDF `json:"kdf"`
}

// IsRootItem reports whether data has the form of a wrapped root item. It does
// not tell whether any passphrase opens it.
func IsRootItem(data []byte) bool {
	var i wrappedRootItem
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return len(data) <= maxWrappedRootItemBytes && dec.Decode(&i) == nil && i.FormatVersion == wrappedRootFormatVersion &&
		len(i.Nonce) == wrappedRootNonceSize && len(i.Ciphertext) == wrappedRootCiphertextSize
}

type wrappedRootItem struct {
	FormatVersion   int            `json:"format_version"`
	ItemPurpose     string         `json:"item_purpose"`
	RootLineage     string         `json:"root_lineage"`
	AlgorithmID     string         `json:"algorithm_id"`
	KDF             wrappedRootKDF `json:"kdf"`
	Nonce           []byte         `json:"nonce"`
	Ciphertext      []byte         `json:"ciphertext"`
	CreatedAt       string         `json:"created_at"`
	ProviderKind    string         `json:"provider_kind"`
	ProtectionLevel string         `json:"protection_level"`
}

// KeyItemsDirPath returns the owner-only key-items directory
// <data-dir>/keys. Backup/export code must exclude this directory.
func KeyItemsDirPath(dataDir string) (string, error) {
	if strings.TrimSpace(dataDir) == "" || strings.ContainsRune(dataDir, 0) {
		return "", fmt.Errorf("%w: data directory path is invalid", ErrInvalidInput)
	}
	return filepath.Join(dataDir, KeyItemsDirName), nil
}

// PassphraseRootItemPath returns the exact wrapped-ROOT item path
// <data-dir>/keys/audit-root.v1.json (separate from the vault KEK item
// <data-dir>/keys/vault-kek.v1.json).
func PassphraseRootItemPath(dataDir string) (string, error) {
	keysDir, err := KeyItemsDirPath(dataDir)
	if err != nil {
		return "", err
	}
	return filepath.Join(keysDir, PassphraseRootItemFileName), nil
}

func validateWrappedRootHeader(h wrappedRootHeader) error {
	if h.FormatVersion != wrappedRootFormatVersion {
		return ErrWrappedRootInvalid
	}
	if h.ItemPurpose != RootItemPurpose {
		return ErrWrappedRootInvalid
	}
	if h.RootLineage == "" || !utf8.ValidString(h.RootLineage) {
		return ErrWrappedRootInvalid
	}
	if h.AlgorithmID != AlgorithmAES256GCM {
		return ErrWrappedRootInvalid
	}
	if h.KDF.ID != Argon2idAlgorithm || h.KDF.Version != Argon2idVersionValue {
		return ErrWrappedRootInvalid
	}
	if len(h.KDF.Salt) < wrappedRootSaltSize || len(h.KDF.Salt) > 4096 {
		return ErrWrappedRootInvalid
	}
	if h.KDF.MemoryKiB < Argon2idMinMemoryKiB || h.KDF.MemoryKiB > Argon2idMaxMemoryKiB {
		return ErrWrappedRootInvalid
	}
	if h.KDF.Time < Argon2idMinTime || h.KDF.Time > Argon2idMaxTime {
		return ErrWrappedRootInvalid
	}
	if h.KDF.Parallelism < 1 || h.KDF.Parallelism > Argon2idMaxParallelism {
		return ErrWrappedRootInvalid
	}
	return nil
}

func canonicalWrappedRootHeader(h wrappedRootHeader) ([]byte, error) {
	if err := validateWrappedRootHeader(h); err != nil {
		return nil, err
	}
	b, err := json.Marshal(h)
	if err != nil {
		return nil, ErrWrappedRootInvalid
	}
	return b, nil
}

func sealWrappedRootCiphertext(key, plaintext, nonce, aad []byte) ([]byte, error) {
	if len(key) != 32 || len(plaintext) != RootKeySize || len(nonce) != wrappedRootNonceSize {
		return nil, ErrWrappedRootInvalid
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrProviderFailed
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrProviderFailed
	}
	return gcm.Seal(nil, nonce, plaintext, aad), nil
}

func openWrappedRootCiphertext(key, ciphertext, nonce, aad []byte) ([]byte, error) {
	if len(key) != 32 || len(ciphertext) != wrappedRootCiphertextSize || len(nonce) != wrappedRootNonceSize {
		return nil, ErrWrappedRootInvalid
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrProviderFailed
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrProviderFailed
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrProviderLocked
	}
	if len(plaintext) != RootKeySize {
		zeroBytes(plaintext)
		return nil, ErrProviderLocked
	}
	return plaintext, nil
}

func encodeWrappedRootItem(h wrappedRootHeader, nonce, ciphertext []byte, createdAt time.Time) ([]byte, error) {
	if err := validateWrappedRootHeader(h); err != nil {
		return nil, err
	}
	if len(nonce) != wrappedRootNonceSize || len(ciphertext) != wrappedRootCiphertextSize {
		return nil, ErrWrappedRootInvalid
	}
	if createdAt.IsZero() {
		return nil, ErrWrappedRootInvalid
	}
	item := wrappedRootItem{
		FormatVersion:   h.FormatVersion,
		ItemPurpose:     h.ItemPurpose,
		RootLineage:     h.RootLineage,
		AlgorithmID:     h.AlgorithmID,
		KDF:             h.KDF,
		Nonce:           append([]byte(nil), nonce...),
		Ciphertext:      append([]byte(nil), ciphertext...),
		CreatedAt:       createdAt.UTC().Format(time.RFC3339Nano),
		ProviderKind:    ProviderKindPassphrase.String(),
		ProtectionLevel: ProtectionLevelPassphrase,
	}
	out, err := json.Marshal(item)
	if err != nil {
		return nil, ErrWrappedRootInvalid
	}
	if len(out) > maxWrappedRootItemBytes {
		return nil, ErrWrappedRootInvalid
	}
	return out, nil
}

func validateWrappedRootItem(item wrappedRootItem) error {
	h := wrappedRootHeader{
		FormatVersion: item.FormatVersion,
		ItemPurpose:   item.ItemPurpose,
		RootLineage:   item.RootLineage,
		AlgorithmID:   item.AlgorithmID,
		KDF:           item.KDF,
	}
	if err := validateWrappedRootHeader(h); err != nil {
		return err
	}
	if item.ProviderKind != ProviderKindPassphrase.String() || item.ProtectionLevel != ProtectionLevelPassphrase {
		return ErrWrappedRootInvalid
	}
	if len(item.Nonce) != wrappedRootNonceSize {
		return ErrWrappedRootInvalid
	}
	if len(item.Ciphertext) != wrappedRootCiphertextSize {
		return ErrWrappedRootInvalid
	}
	parsed, err := time.Parse(time.RFC3339Nano, item.CreatedAt)
	if err != nil || parsed.UTC().Format(time.RFC3339Nano) != item.CreatedAt {
		return ErrWrappedRootInvalid
	}
	return nil
}

// PassphraseRootProvider stores the audit ROOT as the separate owner-only
// wrapped-ROOT key-item file <data-dir>/keys/audit-root.v1.json outside the
// SQLite DB. The passphrase-derived wrapping key exists only in memory and is
// never persisted; ROOT/passphrase/key bytes never appear in errors or logs.
type PassphraseRootProvider struct {
	mu         sync.Mutex
	dataDir    string
	keysDir    string
	itemPath   string
	passphrase []byte
	kdf        PassphraseKDF
	params     Argon2idParams
}

// NewPassphraseRootProvider validates the passphrase configuration and creates
// a production passphrase-mode audit ROOT provider using Argon2idKDF
// (golang.org/x/crypto/argon2; version 19; memory >= 64 MiB, time >= 3,
// parallelism >= 1). There is no fallback KDF.
func NewPassphraseRootProvider(dataDir string, passphrase []byte) (*PassphraseRootProvider, error) {
	return newPassphraseRootProviderWithKDF(dataDir, passphrase, NewArgon2idKDF())
}

// newPassphraseRootProviderWithKDF is an unexported in-package test hook for
// deterministic wrapped-ROOT format/tamper tests. Production callers must use
// NewPassphraseRootProvider (Argon2id only); it is not a fallback path.
func newPassphraseRootProviderWithKDF(dataDir string, passphrase []byte, kdf PassphraseKDF) (*PassphraseRootProvider, error) {
	keysDir, err := KeyItemsDirPath(dataDir)
	if err != nil {
		return nil, err
	}
	itemPath, err := PassphraseRootItemPath(dataDir)
	if err != nil {
		return nil, err
	}
	if len(passphrase) == 0 {
		return nil, fmt.Errorf("%w: passphrase is required", ErrProviderFailed)
	}
	if kdf == nil || kdf.Algorithm() != Argon2idAlgorithm || kdf.Version() != Argon2idVersionValue {
		return nil, fmt.Errorf("%w: vetted Argon2id KDF is required", ErrProviderFailed)
	}
	return &PassphraseRootProvider{
		dataDir:    dataDir,
		keysDir:    keysDir,
		itemPath:   itemPath,
		passphrase: append([]byte(nil), passphrase...),
		kdf:        kdf,
		params: Argon2idParams{
			MemoryKiB:   Argon2idMinMemoryKiB,
			Time:        Argon2idMinTime,
			Parallelism: 1,
		},
	}, nil
}

// Close zeroizes the in-memory passphrase copy best effort.
func (p *PassphraseRootProvider) Close() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	zeroBytes(p.passphrase)
	p.passphrase = nil
	return nil
}

func (p *PassphraseRootProvider) Probe(ctx context.Context) (ProviderInfo, error) {
	if p == nil {
		return ProviderInfo{}, ErrProviderFailed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ProviderInfo{}, ErrProviderUnavailable
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.passphrase) == 0 {
		return ProviderInfo{}, ErrProviderLocked
	}
	info, err := os.Stat(p.dataDir)
	if err != nil || !info.IsDir() {
		return ProviderInfo{}, ErrProviderUnavailable
	}
	if existing, err := os.Lstat(p.keysDir); err == nil {
		if existing.Mode()&os.ModeSymlink != 0 || !existing.IsDir() {
			return ProviderInfo{}, ErrProviderFailed
		}
		if err := verifyKeyDirPermissions(p.keysDir); err != nil {
			return ProviderInfo{}, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return ProviderInfo{}, ErrProviderFailed
	}
	return ProviderInfo{Kind: ProviderKindPassphrase, ProtectionLevel: ProtectionLevelPassphrase}, nil
}

func (p *PassphraseRootProvider) ensureKeysDir() error {
	if info, err := os.Lstat(p.keysDir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return ErrProviderFailed
		}
		return verifyKeyDirPermissions(p.keysDir)
	} else if !errors.Is(err, os.ErrNotExist) {
		return ErrProviderFailed
	}
	if err := os.Mkdir(p.keysDir, 0o700); err != nil {
		if errors.Is(err, os.ErrExist) {
			info, statErr := os.Lstat(p.keysDir)
			if statErr != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				return ErrProviderFailed
			}
			return verifyKeyDirPermissions(p.keysDir)
		}
		return ErrProviderFailed
	}
	return verifyKeyDirPermissions(p.keysDir)
}

func (p *PassphraseRootProvider) sealRecordLocked(ctx context.Context, rec RootRecord, createdAt time.Time) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, ErrProviderUnavailable
	}
	if err := validateRootRecord(rec); err != nil {
		return nil, err
	}
	salt := make([]byte, wrappedRootSaltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, ErrProviderFailed
	}
	nonce := make([]byte, wrappedRootNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, ErrProviderFailed
	}
	params := p.params
	wrappingKey, err := p.kdf.DeriveKey(p.passphrase, salt, params)
	if err != nil {
		return nil, ErrProviderFailed
	}
	defer zeroBytes(wrappingKey)
	if len(wrappingKey) != 32 {
		return nil, ErrProviderFailed
	}
	header := wrappedRootHeader{
		FormatVersion: wrappedRootFormatVersion,
		ItemPurpose:   RootItemPurpose,
		RootLineage:   rec.RootLineage,
		AlgorithmID:   AlgorithmAES256GCM,
		KDF: wrappedRootKDF{
			ID:          Argon2idAlgorithm,
			Version:     Argon2idVersionValue,
			Salt:        salt,
			MemoryKiB:   params.MemoryKiB,
			Time:        params.Time,
			Parallelism: params.Parallelism,
		},
	}
	aad, err := canonicalWrappedRootHeader(header)
	if err != nil {
		return nil, err
	}
	ciphertext, err := sealWrappedRootCiphertext(wrappingKey, rec.Root, nonce, aad)
	if err != nil {
		return nil, err
	}
	return encodeWrappedRootItem(header, nonce, ciphertext, createdAt)
}

func (p *PassphraseRootProvider) writeItemAtomicLocked(data []byte) error {
	f, err := os.CreateTemp(p.keysDir, ".audit-root-*.tmp")
	if err != nil {
		return ErrProviderFailed
	}
	tmpPath := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := secureKeyFilePermissions(f); err != nil {
		_ = f.Close()
		return ErrProviderFailed
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return ErrProviderFailed
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return ErrProviderFailed
	}
	if err := f.Close(); err != nil {
		return ErrProviderFailed
	}
	if err := os.Rename(tmpPath, p.itemPath); err != nil {
		return ErrProviderFailed
	}
	cleanup = false
	if err := syncKeyDir(p.keysDir); err != nil {
		return err
	}
	return nil
}

func (p *PassphraseRootProvider) CreateRoot(ctx context.Context, rec RootRecord) error {
	if p == nil {
		return ErrProviderFailed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ErrProviderUnavailable
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.passphrase) == 0 {
		return ErrProviderLocked
	}
	if err := validateRootRecord(rec); err != nil {
		return err
	}
	if _, err := os.Lstat(p.itemPath); err == nil {
		return ErrRootItemExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return ErrProviderFailed
	}
	if err := p.ensureKeysDir(); err != nil {
		return err
	}
	data, err := p.sealRecordLocked(ctx, rec, time.Now().UTC())
	if err != nil {
		return err
	}
	return p.writeItemAtomicLocked(data)
}

func (p *PassphraseRootProvider) ReplaceRoot(ctx context.Context, rec RootRecord) error {
	if p == nil {
		return ErrProviderFailed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ErrProviderUnavailable
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.passphrase) == 0 {
		return ErrProviderLocked
	}
	if err := validateRootRecord(rec); err != nil {
		return err
	}
	if info, err := os.Lstat(p.itemPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return ErrProviderFailed
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return ErrProviderFailed
	}
	if err := p.ensureKeysDir(); err != nil {
		return err
	}
	data, err := p.sealRecordLocked(ctx, rec, time.Now().UTC())
	if err != nil {
		return err
	}
	return p.writeItemAtomicLocked(data)
}

func (p *PassphraseRootProvider) LoadRoot(ctx context.Context) (RootRecord, error) {
	if p == nil {
		return RootRecord{}, ErrProviderFailed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return RootRecord{}, ErrProviderUnavailable
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.passphrase) == 0 {
		return RootRecord{}, ErrProviderLocked
	}
	f, err := openKeyFileNoFollow(p.itemPath)
	if err != nil {
		return RootRecord{}, err
	}
	defer f.Close()
	if err := verifyKeyFilePermissions(f); err != nil {
		return RootRecord{}, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxWrappedRootItemBytes+1))
	if err != nil {
		return RootRecord{}, ErrProviderFailed
	}
	if len(raw) == 0 || len(raw) > maxWrappedRootItemBytes {
		return RootRecord{}, ErrWrappedRootInvalid
	}
	return p.openItemLocked(raw)
}

// RewrapRootItem returns the ROOT item wrapped for a new passphrase, after
// checking that the new passphrase opens it. Nothing is written.
func (p *PassphraseRootProvider) RewrapRootItem(ctx context.Context, passphrase []byte) ([]byte, error) {
	rec, err := p.LoadRoot(ctx)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(rec.Root)
	q, err := newPassphraseRootProviderWithKDF(p.dataDir, passphrase, p.kdf)
	if err != nil {
		return nil, err
	}
	defer func() { _ = q.Close() }()
	q.mu.Lock()
	defer q.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	data, err := q.sealRecordLocked(ctx, rec, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	again, err := q.openItemLocked(data)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(again.Root)
	if again.RootLineage != rec.RootLineage || !bytes.Equal(again.Root, rec.Root) {
		return nil, ErrProviderFailed
	}
	return data, nil
}

func (p *PassphraseRootProvider) openItemLocked(raw []byte) (RootRecord, error) {
	// Reject duplicate keys (literal/escaped/case-variant at the
	// top level and nested kdf object), wrong-case or unknown field names and
	// trailing data before decoding; encoding/json is case-insensitive and
	// last-wins on duplicate keys.
	if err := validateStrictJSONSchema(raw, wrappedRootItemStrictSchema); err != nil {
		return RootRecord{}, ErrWrappedRootInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var item wrappedRootItem
	if err := dec.Decode(&item); err != nil {
		return RootRecord{}, ErrWrappedRootInvalid
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return RootRecord{}, ErrWrappedRootInvalid
	}
	if err := validateWrappedRootItem(item); err != nil {
		return RootRecord{}, err
	}
	header := wrappedRootHeader{
		FormatVersion: item.FormatVersion,
		ItemPurpose:   item.ItemPurpose,
		RootLineage:   item.RootLineage,
		AlgorithmID:   item.AlgorithmID,
		KDF:           item.KDF,
	}
	aad, err := canonicalWrappedRootHeader(header)
	if err != nil {
		return RootRecord{}, err
	}
	params := Argon2idParams{
		MemoryKiB:   item.KDF.MemoryKiB,
		Time:        item.KDF.Time,
		Parallelism: item.KDF.Parallelism,
	}
	wrappingKey, err := p.kdf.DeriveKey(p.passphrase, item.KDF.Salt, params)
	if err != nil {
		return RootRecord{}, ErrProviderFailed
	}
	defer zeroBytes(wrappingKey)
	if len(wrappingKey) != 32 {
		return RootRecord{}, ErrProviderFailed
	}
	plaintext, err := openWrappedRootCiphertext(wrappingKey, item.Ciphertext, item.Nonce, aad)
	if err != nil {
		return RootRecord{}, err
	}
	if len(plaintext) != RootKeySize {
		zeroBytes(plaintext)
		return RootRecord{}, ErrProviderLocked
	}
	return RootRecord{RootLineage: item.RootLineage, Root: plaintext}, nil
}
