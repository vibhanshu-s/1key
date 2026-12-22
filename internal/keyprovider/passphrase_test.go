package keyprovider

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newTestPassphraseProvider(t *testing.T, dir, pass string) *PassphraseProvider {
	t.Helper()
	p, err := NewPassphraseProvider(ProviderOptions{Kind: KindPassphrase, DataDir: dir, UnlockMaterial: []byte(pass)})
	if err != nil {
		t.Fatalf("NewPassphraseProvider: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func TestPassphraseProviderRoundTripAndHonestLabel(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	p := newTestPassphraseProvider(t, dir, "correct horse battery staple")
	info, err := p.Probe(ctx)
	if err != nil || ValidateProviderInfo(info) != nil || info.ProtectionLevel != ProtectionLevelPassphrase {
		t.Fatalf("Probe = %+v, %v", info, err)
	}
	ki, err := p.CreateKEK(ctx, 1)
	if err != nil || ValidateKEKInfo(ki) != nil {
		t.Fatalf("CreateKEK = %+v, %v", ki, err)
	}
	if _, err := p.CreateKEK(ctx, 1); !errors.Is(err, ErrKEKAlreadyExists) {
		t.Fatalf("second CreateKEK err = %v, want ErrKEKAlreadyExists", err)
	}
	dek := bytes.Repeat([]byte{7}, KEKSize)
	w, err := p.WrapDEK(ctx, 1, dek, []byte("aad"))
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}

	// A fresh provider with the same passphrase unlocks and unwraps.
	p2 := newTestPassphraseProvider(t, dir, "correct horse battery staple")
	if _, err := p2.Unlock(ctx, 1); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	got, err := p2.UnwrapDEK(ctx, 1, w, []byte("aad"))
	if err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("UnwrapDEK = %x, %v", got, err)
	}
	if _, err := p2.UnwrapDEK(ctx, 1, w, []byte("other-aad")); err == nil {
		t.Fatal("UnwrapDEK with wrong AAD succeeded")
	}
}

func TestPassphraseProviderWrongPassphraseDenied(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	p := newTestPassphraseProvider(t, dir, "right passphrase")
	if _, err := p.CreateKEK(ctx, 1); err != nil {
		t.Fatal(err)
	}
	bad := newTestPassphraseProvider(t, dir, "wrong passphrase")
	_, err := bad.Unlock(ctx, 1)
	if !errors.Is(err, ErrProviderDenied) {
		t.Fatalf("Unlock with wrong passphrase err = %v, want ErrProviderDenied", err)
	}
	if strings.Contains(err.Error(), "wrong passphrase") || strings.Contains(err.Error(), dir) {
		t.Fatalf("error leaks input: %q", err)
	}
	if _, err := bad.WrapDEK(ctx, 1, make([]byte, KEKSize), nil); !errors.Is(err, ErrProviderLocked) {
		t.Fatalf("WrapDEK while locked err = %v", err)
	}
}

func TestPassphraseProviderItemNeverHoldsPlaintextKEKOrPassphrase(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	pass := "PASSPHRASE-CANARY-NOT-REAL-9f1c"
	p := newTestPassphraseProvider(t, dir, pass)
	if _, err := p.CreateKEK(ctx, 1); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "keys", "vault-kek-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(pass)) {
		t.Fatal("KEK item contains the passphrase")
	}
	if bytes.Contains(data, p.keks[1]) {
		t.Fatal("KEK item contains plaintext KEK bytes")
	}
}

func TestPassphraseProviderTamperedItemFailsClosed(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	p := newTestPassphraseProvider(t, dir, "pw-tamper")
	if _, err := p.CreateKEK(ctx, 1); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "keys", "vault-kek-v1.json")
	data, _ := os.ReadFile(path)
	cases := map[string][]byte{
		"weak-params":  bytes.Replace(data, []byte(`"m":65536`), []byte(`"m":8`), 1),
		"huge-params":  bytes.Replace(data, []byte(`"m":65536`), []byte(`"m":999999999`), 1),
		"unknown-key":  bytes.Replace(data, []byte(`{"format"`), []byte(`{"x":1,"format"`), 1),
		"version-swap": bytes.Replace(data, []byte(`"kek_version":1`), []byte(`"kek_version":2`), 1),
		"garbage":      []byte("not json"),
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if bytes.Equal(body, data) {
				t.Fatal("tamper case did not change the item")
			}
			if err := os.WriteFile(path, body, 0o600); err != nil {
				t.Fatal(err)
			}
			q := newTestPassphraseProvider(t, dir, "pw-tamper")
			if _, err := q.Unlock(ctx, 1); err == nil {
				t.Fatal("tampered item unlocked")
			}
		})
	}
}

func TestPassphraseProviderCloseWipesAndFailsClosed(t *testing.T) {
	ctx := context.Background()
	p := newTestPassphraseProvider(t, t.TempDir(), "pw-close")
	if _, err := p.CreateKEK(ctx, 1); err != nil {
		t.Fatal(err)
	}
	k := p.keks[1]
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k, make([]byte, KEKSize)) {
		t.Fatal("Close did not wipe KEK buffer")
	}
	if _, err := p.WrapDEK(ctx, 1, make([]byte, KEKSize), nil); !errors.Is(err, ErrProviderLocked) {
		t.Fatalf("WrapDEK after Close err = %v", err)
	}
	if _, err := p.Probe(ctx); err == nil {
		t.Fatal("Probe after Close succeeded")
	}
}

func TestNewPassphraseProviderRejectsBadOptions(t *testing.T) {
	for _, opts := range []ProviderOptions{
		{Kind: KindOSStore, Target: "a/b"},
		{Kind: KindPassphrase, DataDir: t.TempDir()},
		{Kind: KindPassphrase, UnlockMaterial: []byte("x")},
	} {
		if _, err := NewPassphraseProvider(opts); err == nil {
			t.Fatalf("NewPassphraseProvider(%+v) succeeded", opts.Kind)
		}
	}
}

// Review B16: flipping any bit of salt, nonce or ciphertext, or changing
// parameters within the valid bounds, must fail unlock (AAD + GCM tag).
func TestPassphraseProviderBitFlipsFailClosed(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	p := newTestPassphraseProvider(t, dir, "pw-bitflip")
	if _, err := p.CreateKEK(ctx, 1); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "keys", "vault-kek-v1.json")
	orig, _ := os.ReadFile(path)
	var item passphraseItem
	if err := json.Unmarshal(orig, &item); err != nil {
		t.Fatal(err)
	}
	flip := func(b64 string) string {
		b, _ := base64.StdEncoding.DecodeString(b64)
		b[len(b)/2] ^= 0x01
		return base64.StdEncoding.EncodeToString(b)
	}
	cases := map[string]func(*passphraseItem){
		"salt":       func(i *passphraseItem) { i.Salt = flip(i.Salt) },
		"nonce":      func(i *passphraseItem) { i.Nonce = flip(i.Nonce) },
		"ciphertext": func(i *passphraseItem) { i.Ciphertext = flip(i.Ciphertext) },
		"time-param": func(i *passphraseItem) { i.Params.Time = 4 },
		"threads":    func(i *passphraseItem) { i.Params.Threads = 2 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			it := item
			mutate(&it)
			b, _ := json.Marshal(it)
			if err := os.WriteFile(path, b, 0o600); err != nil {
				t.Fatal(err)
			}
			q := newTestPassphraseProvider(t, dir, "pw-bitflip")
			if _, err := q.Unlock(ctx, 1); err == nil {
				t.Fatal("tampered item unlocked")
			}
		})
	}
}

// Settings that are too cheap to protect, or so dear that opening would freeze
// the computer, are refused before any work is done.
func TestArgon2SettingsHaveLimits(t *testing.T) {
	if !validParams(DefaultArgon2idParams) {
		t.Fatal("the default settings are refused")
	}
	for name, change := range map[string]func(*Argon2idParams){
		"little memory": func(p *Argon2idParams) { p.MemoryKiB = argon2MinMemoryKiB - 1 },
		"huge memory":   func(p *Argon2idParams) { p.MemoryKiB = argon2MaxMemoryKiB + 1 },
		"few passes":    func(p *Argon2idParams) { p.Time = argon2MinTime - 1 },
		"many passes":   func(p *Argon2idParams) { p.Time = argon2MaxTime + 1 },
		"no thread":     func(p *Argon2idParams) { p.Threads = 0 },
		"many threads":  func(p *Argon2idParams) { p.Threads = argon2MaxThreads + 1 },
	} {
		p := DefaultArgon2idParams
		change(&p)
		if validParams(p) {
			t.Errorf("%s: accepted", name)
		}
	}
}
