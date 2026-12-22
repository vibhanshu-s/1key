package vault

// Test-only in-memory KEK provider implementing keyprovider.KEKProvider for
// crypto-core tests. It is never shipped in production code; concrete
// passphrase/OS-store providers and the provider factory are scope.
// KEK bytes remain inside the provider; only wrapped DEKs leave it.

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"sync"

	"1api.local/core/internal/keyprovider"
)

type memKEKProvider struct {
	mu sync.Mutex

	kind     keyprovider.ProviderKind
	label    string
	probeErr error

	keys     map[uint32][]byte
	unlocked map[uint32][]byte
	closed   bool

	createErr error
	unlockErr error
	wrapErr   error
	unwrapErr error
	deleteErr error

	unlockInfoOverride *keyprovider.KEKInfo
	probeInfoOverride  *keyprovider.ProviderInfo

	createCalls int
	unlockCalls int
	wrapCalls   int
	unwrapCalls int
	deleteCalls int
	closeCalls  int

	wrapNonces map[[keyprovider.NonceSize]byte]int

	// Optional test blocking hooks (nil in normal tests) used to hold a
	// provider WrapDEK call in flight while another goroutine calls Core.Close.
	wrapStarted chan struct{}
	wrapRelease chan struct{}
}

func newMemKEKProvider(kind keyprovider.ProviderKind) *memKEKProvider {
	label := keyprovider.ProtectionLevelPassphrase
	if kind == keyprovider.KindOSStore {
		label = keyprovider.ProtectionLevelOSStore
	}
	return &memKEKProvider{
		kind:       kind,
		label:      label,
		keys:       make(map[uint32][]byte),
		unlocked:   make(map[uint32][]byte),
		wrapNonces: make(map[[keyprovider.NonceSize]byte]int),
	}
}

func (p *memKEKProvider) honestInfo() keyprovider.ProviderInfo {
	return keyprovider.ProviderInfo{
		Kind:            p.kind,
		ProtectionLevel: p.label,
		AlgorithmID:     keyprovider.AlgorithmAES256GCM,
	}
}

func (p *memKEKProvider) honestKEKInfo(v uint32) keyprovider.KEKInfo {
	return keyprovider.KEKInfo{
		Kind:            p.kind,
		ProtectionLevel: p.label,
		KekVersion:      v,
		AlgorithmID:     keyprovider.AlgorithmAES256GCM,
	}
}

func (p *memKEKProvider) Probe(ctx context.Context) (keyprovider.ProviderInfo, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return keyprovider.ProviderInfo{}, keyprovider.ErrProviderUnavailable
	}
	if p.probeErr != nil {
		return keyprovider.ProviderInfo{}, p.probeErr
	}
	if p.probeInfoOverride != nil {
		return *p.probeInfoOverride, nil
	}
	return p.honestInfo(), nil
}

func (p *memKEKProvider) CreateKEK(ctx context.Context, kekVersion uint32) (keyprovider.KEKInfo, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.createCalls++
	if p.closed || ctx.Err() != nil {
		return keyprovider.KEKInfo{}, keyprovider.ErrProviderLocked
	}
	if p.createErr != nil {
		return keyprovider.KEKInfo{}, p.createErr
	}
	if kekVersion == 0 {
		return keyprovider.KEKInfo{}, keyprovider.ErrInvalidInput
	}
	if _, exists := p.keys[kekVersion]; exists {
		return keyprovider.KEKInfo{}, keyprovider.ErrKEKAlreadyExists
	}
	kek := make([]byte, keyprovider.KEKSize)
	if _, err := rand.Read(kek); err != nil {
		wipeBytes(kek)
		return keyprovider.KEKInfo{}, keyprovider.ErrProviderFailed
	}
	p.keys[kekVersion] = kek
	return p.honestKEKInfo(kekVersion), nil
}

func (p *memKEKProvider) Unlock(ctx context.Context, kekVersion uint32) (keyprovider.KEKInfo, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.unlockCalls++
	if p.closed || ctx.Err() != nil {
		return keyprovider.KEKInfo{}, keyprovider.ErrProviderLocked
	}
	if p.unlockErr != nil {
		return keyprovider.KEKInfo{}, p.unlockErr
	}
	kek, ok := p.keys[kekVersion]
	if !ok {
		return keyprovider.KEKInfo{}, keyprovider.ErrProviderNotFound
	}
	p.unlocked[kekVersion] = append([]byte(nil), kek...)
	if p.unlockInfoOverride != nil {
		return *p.unlockInfoOverride, nil
	}
	return p.honestKEKInfo(kekVersion), nil
}

func (p *memKEKProvider) ReplaceKEK(ctx context.Context, kekVersion uint32, replaceExisting bool) (keyprovider.KEKInfo, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || ctx.Err() != nil {
		return keyprovider.KEKInfo{}, keyprovider.ErrProviderLocked
	}
	if kekVersion == 0 {
		return keyprovider.KEKInfo{}, keyprovider.ErrInvalidInput
	}
	if _, exists := p.keys[kekVersion]; exists && !replaceExisting {
		return keyprovider.KEKInfo{}, keyprovider.ErrKEKAlreadyExists
	}
	kek := make([]byte, keyprovider.KEKSize)
	if _, err := rand.Read(kek); err != nil {
		wipeBytes(kek)
		return keyprovider.KEKInfo{}, keyprovider.ErrProviderFailed
	}
	if old, ok := p.keys[kekVersion]; ok {
		wipeBytes(old)
	}
	if old, ok := p.unlocked[kekVersion]; ok {
		wipeBytes(old)
		delete(p.unlocked, kekVersion)
	}
	p.keys[kekVersion] = kek
	return p.honestKEKInfo(kekVersion), nil
}

func (p *memKEKProvider) WrapDEK(ctx context.Context, kekVersion uint32, plaintextDEK, aad []byte) (keyprovider.WrappedKey, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.wrapCalls++
	if p.closed || ctx.Err() != nil {
		return keyprovider.WrappedKey{}, keyprovider.ErrProviderLocked
	}
	if p.wrapErr != nil {
		return keyprovider.WrappedKey{}, p.wrapErr
	}
	if len(plaintextDEK) != DEKSize {
		return keyprovider.WrappedKey{}, keyprovider.ErrProviderFailed
	}
	if len(aad) == 0 {
		return keyprovider.WrappedKey{}, keyprovider.ErrInvalidInput
	}
	kek, ok := p.unlocked[kekVersion]
	if !ok {
		return keyprovider.WrappedKey{}, keyprovider.ErrProviderLocked
	}
	if p.wrapStarted != nil {
		p.wrapStarted <- struct{}{}
	}
	if p.wrapRelease != nil {
		<-p.wrapRelease
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return keyprovider.WrappedKey{}, keyprovider.ErrProviderFailed
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return keyprovider.WrappedKey{}, keyprovider.ErrProviderFailed
	}
	var nonce [keyprovider.NonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return keyprovider.WrappedKey{}, keyprovider.ErrProviderFailed
	}
	if allZero(nonce[:]) {
		return keyprovider.WrappedKey{}, keyprovider.ErrProviderFailed
	}
	p.wrapNonces[nonce]++
	ct := gcm.Seal(nil, nonce[:], plaintextDEK, aad)
	if len(ct) != keyprovider.WrappedDEKSize {
		return keyprovider.WrappedKey{}, keyprovider.ErrProviderFailed
	}
	return keyprovider.WrappedKey{
		AlgorithmID: keyprovider.AlgorithmAES256GCM,
		Nonce:       nonce,
		Ciphertext:  append([]byte(nil), ct...),
	}, nil
}

func (p *memKEKProvider) UnwrapDEK(ctx context.Context, kekVersion uint32, wrapped keyprovider.WrappedKey, aad []byte) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.unwrapCalls++
	if p.closed || ctx.Err() != nil {
		return nil, keyprovider.ErrProviderLocked
	}
	if p.unwrapErr != nil {
		return nil, p.unwrapErr
	}
	if err := keyprovider.ValidateWrappedKey(wrapped); err != nil {
		return nil, keyprovider.ErrProviderFailed
	}
	if len(aad) == 0 {
		return nil, keyprovider.ErrInvalidInput
	}
	kek, ok := p.unlocked[kekVersion]
	if !ok {
		return nil, keyprovider.ErrProviderLocked
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, keyprovider.ErrProviderFailed
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, keyprovider.ErrProviderFailed
	}
	dek, err := gcm.Open(nil, wrapped.Nonce[:], wrapped.Ciphertext, aad)
	if err != nil {
		return nil, keyprovider.ErrProviderFailed
	}
	if len(dek) != DEKSize {
		wipeBytes(dek)
		return nil, keyprovider.ErrProviderFailed
	}
	return dek, nil
}

func (p *memKEKProvider) DeleteKEK(ctx context.Context, kekVersion uint32) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.deleteCalls++
	if p.closed || ctx.Err() != nil {
		return keyprovider.ErrProviderLocked
	}
	if p.deleteErr != nil {
		return p.deleteErr
	}
	kek, ok := p.keys[kekVersion]
	if !ok {
		return keyprovider.ErrProviderNotFound
	}
	wipeBytes(kek)
	delete(p.keys, kekVersion)
	if u, ok := p.unlocked[kekVersion]; ok {
		wipeBytes(u)
		delete(p.unlocked, kekVersion)
	}
	return nil
}

func (p *memKEKProvider) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closeCalls++
	if p.closed {
		return nil
	}
	for k, v := range p.keys {
		wipeBytes(v)
		delete(p.keys, k)
	}
	for k, v := range p.unlocked {
		wipeBytes(v)
		delete(p.unlocked, k)
	}
	p.closed = true
	return nil
}

// replaceKEKBytesForTest overwrites a stored/unlocked KEK to simulate a wrong
// KEK at the same version (test-only).
func (p *memKEKProvider) replaceKEKBytesForTest(kekVersion uint32, kek []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.keys[kekVersion]; !ok {
		return errors.New("test provider: version not present")
	}
	if len(kek) != keyprovider.KEKSize {
		return errors.New("test provider: bad keK length")
	}
	if old, ok := p.keys[kekVersion]; ok {
		wipeBytes(old)
	}
	if old, ok := p.unlocked[kekVersion]; ok {
		wipeBytes(old)
	}
	p.keys[kekVersion] = append([]byte(nil), kek...)
	p.unlocked[kekVersion] = append([]byte(nil), kek...)
	return nil
}
