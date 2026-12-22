package vault

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func testAEADInputs(t *testing.T) (dek, plaintext, aad []byte) {
	t.Helper()
	dek, err := generateDEK()
	if err != nil {
		t.Fatalf("generateDEK: %v", err)
	}
	plaintext = []byte("sk-CANARY-CRYPTO-SECRET-0123456789")
	aad, err = SecretAAD(sampleSecretAADFields())
	if err != nil {
		t.Fatalf("SecretAAD: %v", err)
	}
	return dek, plaintext, aad
}

func TestSealOpenRoundTripAndEnvelopeShape(t *testing.T) {
	dek, plaintext, aad := testAEADInputs(t)
	defer wipeBytes(dek)
	nonce, ciphertext, err := sealSecretWithRand(dek, plaintext, aad, rand.Reader)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if len(nonce) != SecretNonceSize || allZero(nonce[:]) {
		t.Fatalf("nonce invalid: %x", nonce)
	}
	if len(ciphertext) != len(plaintext)+SecretTagSize {
		t.Fatalf("ciphertext len = %d, want %d", len(ciphertext), len(plaintext)+SecretTagSize)
	}
	if bytes.Contains(ciphertext, plaintext) {
		t.Fatal("plaintext appears verbatim in ciphertext")
	}
	got, err := openSecret(dek, nonce[:], ciphertext, aad)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("roundtrip mismatch")
	}
	wipeBytes(got)
}

func TestOpenRejectsWrongKeyAndTamper(t *testing.T) {
	dek, plaintext, aad := testAEADInputs(t)
	defer wipeBytes(dek)
	nonce, ciphertext, err := sealSecretWithRand(dek, plaintext, aad, rand.Reader)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	wrongDEK := append([]byte(nil), dek...)
	wrongDEK[0] ^= 0xff
	defer wipeBytes(wrongDEK)
	if pt, err := openSecret(wrongDEK, nonce[:], ciphertext, aad); err == nil || pt != nil || !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("wrong DEK open = (%v, %v), want ErrDecryptFailed and nil", pt, err)
	}

	tamperedNonce := nonce
	tamperedNonce[0] ^= 0x01
	if pt, err := openSecret(dek, tamperedNonce[:], ciphertext, aad); err == nil || pt != nil || !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("tampered nonce open = (%v, %v), want ErrDecryptFailed", pt, err)
	}
	tamperedCT := append([]byte(nil), ciphertext...)
	tamperedCT[len(tamperedCT)-1] ^= 0x80 // tag bit
	if pt, err := openSecret(dek, nonce[:], tamperedCT, aad); err == nil || pt != nil || !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("tampered tag open = (%v, %v), want ErrDecryptFailed", pt, err)
	}
	tamperedBody := append([]byte(nil), ciphertext...)
	tamperedBody[0] ^= 0x01
	if pt, err := openSecret(dek, nonce[:], tamperedBody, aad); err == nil || pt != nil || !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("tampered body open = (%v, %v), want ErrDecryptFailed", pt, err)
	}
	tamperedAAD := append([]byte(nil), aad...)
	tamperedAAD[len(tamperedAAD)-1] ^= 0x01
	if pt, err := openSecret(dek, nonce[:], ciphertext, tamperedAAD); err == nil || pt != nil || !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("tampered AAD open = (%v, %v), want ErrDecryptFailed", pt, err)
	}
	// Structural failures map to ErrCiphertextInvalid.
	if pt, err := openSecret(dek, nonce[:11], ciphertext, aad); err == nil || pt != nil || !errors.Is(err, ErrCiphertextInvalid) {
		t.Fatalf("short nonce open = (%v, %v), want ErrCiphertextInvalid", pt, err)
	}
	if pt, err := openSecret(dek, nonce[:], ciphertext[:16], aad); err == nil || pt != nil || !errors.Is(err, ErrCiphertextInvalid) {
		t.Fatalf("short ciphertext open = (%v, %v), want ErrCiphertextInvalid", pt, err)
	}
	if pt, err := openSecret(dek[:16], nonce[:], ciphertext, aad); err == nil || pt != nil || !errors.Is(err, ErrCiphertextInvalid) {
		t.Fatalf("short DEK open = (%v, %v), want ErrCiphertextInvalid", pt, err)
	}
}

func TestSealRejectsInvalidInputs(t *testing.T) {
	dek, plaintext, aad := testAEADInputs(t)
	defer wipeBytes(dek)
	if _, _, err := sealSecretWithRand(dek[:16], plaintext, aad, rand.Reader); !errors.Is(err, ErrCryptoFailed) {
		t.Fatalf("short DEK seal = %v, want ErrCryptoFailed", err)
	}
	if _, _, err := sealSecretWithRand(dek, nil, aad, rand.Reader); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("empty plaintext seal = %v, want ErrInvalidInput", err)
	}
	if _, _, err := sealSecretWithRand(dek, make([]byte, MaxSecretBytes+1), aad, rand.Reader); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("oversize plaintext seal = %v, want ErrInvalidInput", err)
	}
	if _, _, err := sealSecretWithRand(dek, plaintext, nil, rand.Reader); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("empty AAD seal = %v, want ErrInvalidInput", err)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("CANARY-RAND-READER-ERROR") }

func TestNonceRandomFailureFailsClosedAndZeroNonceRejected(t *testing.T) {
	dek, plaintext, aad := testAEADInputs(t)
	defer wipeBytes(dek)
	if _, _, err := sealSecretWithRand(dek, plaintext, aad, failingReader{}); !errors.Is(err, ErrCryptoFailed) {
		t.Fatalf("failing RNG seal = %v, want ErrCryptoFailed", err)
	} else if strings.Contains(err.Error(), "CANARY") {
		t.Fatalf("error leaked raw RNG text: %v", err)
	}
	zeroReader := bytes.NewReader(make([]byte, SecretNonceSize))
	if _, _, err := sealSecretWithRand(dek, plaintext, aad, zeroReader); !errors.Is(err, ErrCryptoFailed) {
		t.Fatalf("zero-nonce RNG seal = %v, want ErrCryptoFailed", err)
	}
	if _, err := generateRandomBytes(DEKSize, failingReader{}); !errors.Is(err, ErrCryptoFailed) {
		t.Fatalf("generateRandomBytes failing RNG = %v, want ErrCryptoFailed", err)
	}
}

func TestNonceUniquenessProperty(t *testing.T) {
	dek, plaintext, aad := testAEADInputs(t)
	defer wipeBytes(dek)
	const n = 1000
	seen := make(map[[SecretNonceSize]byte]struct{}, n)
	ctSeen := make(map[string]struct{}, n)
	for i := 0; i < n; i++ {
		nonce, ct, err := sealSecretWithRand(dek, plaintext, aad, rand.Reader)
		if err != nil {
			t.Fatalf("seal %d: %v", i, err)
		}
		if _, dup := seen[nonce]; dup {
			t.Fatalf("nonce reused at iteration %d", i)
		}
		seen[nonce] = struct{}{}
		if _, dup := ctSeen[string(ct)]; dup {
			t.Fatalf("ciphertext duplicated at iteration %d", i)
		}
		ctSeen[string(ct)] = struct{}{}
	}
}

func TestCredentialUseIsScopedSingleUseAndWipes(t *testing.T) {
	use := &CredentialUse{
		secret:            []byte("sk-CANARY-USE-HANDLE-SECRET"),
		credentialID:      "cred-1",
		credentialVersion: 1,
		providerID:        "prov-1",
		providerName:      "Provider",
		adapterID:         "openai",
		authScheme:        "bearer",
		algorithmID:       AlgorithmAES256GCM,
	}
	if got := use.Metadata(); got.CredentialID != "cred-1" || got.CredentialVersion != 1 || got.AlgorithmID != AlgorithmAES256GCM {
		t.Fatalf("metadata = %+v", got)
	}
	var captured []byte
	if err := use.Use(func(secret []byte) error {
		captured = secret
		if string(secret) != "sk-CANARY-USE-HANDLE-SECRET" {
			t.Fatalf("unexpected secret in use callback")
		}
		return errors.New("callback failure")
	}); err == nil {
		t.Fatal("Use swallowed callback error")
	}
	if !allZero(captured) {
		t.Fatal("secret buffer was not wiped after Use")
	}
	if err := use.Use(func([]byte) error { return nil }); !errors.Is(err, ErrVaultLocked) {
		t.Fatalf("second Use = %v, want ErrVaultLocked", err)
	}
	use.Release()
	use.Release()
	if use.Metadata().CredentialID != "cred-1" {
		t.Fatal("metadata lost after release")
	}
	if err := (&CredentialUse{secret: []byte("x")}).Use(nil); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("nil callback Use = %v, want ErrInvalidInput", err)
	}
}

func TestCredentialUseConcurrentUseFailsClosed(t *testing.T) {
	use := &CredentialUse{
		secret:       []byte("sk-CANARY-CONCURRENT-USE-0123456789"),
		credentialID: "cred-concurrent",
		algorithmID:  AlgorithmAES256GCM,
	}
	const workers = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	var successes atomic.Int32
	var locked atomic.Int32
	var unexpected atomic.Int32
	var callbacks atomic.Int32
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			<-start
			err := use.Use(func(secret []byte) error {
				callbacks.Add(1)
				if string(secret) != "sk-CANARY-CONCURRENT-USE-0123456789" {
					unexpected.Add(1)
				}
				return nil
			})
			switch {
			case err == nil:
				successes.Add(1)
			case errors.Is(err, ErrVaultLocked):
				locked.Add(1)
			default:
				unexpected.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if got := successes.Load(); got != 1 {
		t.Fatalf("successful concurrent Use calls = %d, want 1", got)
	}
	if got := locked.Load(); got != workers-1 {
		t.Fatalf("locked concurrent Use calls = %d, want %d", got, workers-1)
	}
	if got := callbacks.Load(); got != 1 {
		t.Fatalf("Use callbacks invoked = %d, want 1", got)
	}
	if got := unexpected.Load(); got != 0 {
		t.Fatalf("unexpected outcomes = %d", got)
	}
	if err := use.Use(func([]byte) error { return nil }); !errors.Is(err, ErrVaultLocked) {
		t.Fatalf("post-concurrent Use = %v, want ErrVaultLocked", err)
	}
}

func TestCredentialUsePanicWipesAndBecomesUnusable(t *testing.T) {
	use := &CredentialUse{
		secret:       []byte("sk-CANARY-PANIC-USE-0123456789"),
		credentialID: "cred-panic",
		algorithmID:  AlgorithmAES256GCM,
	}
	var captured []byte
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		_ = use.Use(func(secret []byte) error {
			captured = secret
			panic("injected callback panic")
		})
	}()
	if recovered != "injected callback panic" {
		t.Fatalf("recovered panic = %v, want injected panic propagated", recovered)
	}
	if len(captured) == 0 || !allZero(captured) {
		t.Fatal("secret buffer was not wiped when Use callback panicked")
	}
	if err := use.Use(func([]byte) error { return nil }); !errors.Is(err, ErrVaultLocked) {
		t.Fatalf("Use after panic = %v, want ErrVaultLocked", err)
	}
	use.Release()
	if use.Metadata().CredentialID != "cred-panic" {
		t.Fatal("non-secret metadata lost after panic")
	}
}

func TestCredentialUseFormattingNeverPrintsSecret(t *testing.T) {
	canary := "sk-CANARY-FORMAT-SECRET-0123456789"
	use := &CredentialUse{
		secret:       []byte(canary),
		credentialID: "cred-format",
		algorithmID:  AlgorithmAES256GCM,
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		out := fmt.Sprintf(format, use)
		if strings.Contains(out, canary) {
			t.Fatalf("format %q leaked secret: %q", format, out)
		}
		if strings.Contains(out, "sk-CANARY") {
			t.Fatalf("format %q leaked secret prefix: %q", format, out)
		}
		if !strings.Contains(out, "REDACTED") {
			t.Fatalf("format %q did not emit redacted marker: %q", format, out)
		}
	}
	if got := use.String(); strings.Contains(got, canary) || !strings.Contains(got, "REDACTED") {
		t.Fatalf("String() = %q", got)
	}
	if got := use.GoString(); strings.Contains(got, canary) || !strings.Contains(got, "REDACTED") {
		t.Fatalf("GoString() = %q", got)
	}
	use.Release()
}

func FuzzVaultEnvelopeDecryptRejectsTamper(f *testing.F) {
	baseDEK := bytes.Repeat([]byte{0x42}, DEKSize)
	basePlaintext := []byte("sk-fuzz-canary-secret")
	baseAAD := []byte("1API-vault-secret-v1-fuzz-aad")
	baseNonceBytes := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	baseNonce, baseCT, err := sealSecretWithRand(baseDEK, basePlaintext, baseAAD, bytes.NewReader(baseNonceBytes))
	if err != nil {
		f.Fatalf("seed seal: %v", err)
	}
	f.Add([]byte{0x01})
	f.Add([]byte{0x01, 0x02, 0x03})
	f.Add([]byte(strings.Repeat("\xff", 24)))
	f.Fuzz(func(t *testing.T, mutation []byte) {
		if len(mutation) > 256 {
			mutation = mutation[:256]
		}
		nonce := append([]byte(nil), baseNonce[:]...)
		ct := append([]byte(nil), baseCT...)
		aad := append([]byte(nil), baseAAD...)
		for i, b := range mutation {
			if b == 0 {
				continue
			}
			switch i % 3 {
			case 0:
				nonce[int(b)%len(nonce)] ^= b
			case 1:
				ct[int(b)%len(ct)] ^= b
			default:
				aad[int(b)%len(aad)] ^= b
			}
		}
		unchanged := bytes.Equal(nonce, baseNonce[:]) && bytes.Equal(ct, baseCT) && bytes.Equal(aad, baseAAD)
		pt, err := openSecret(baseDEK, nonce, ct, aad)
		if unchanged {
			if err != nil || !bytes.Equal(pt, basePlaintext) {
				t.Fatalf("unchanged envelope failed: %v", err)
			}
			wipeBytes(pt)
			return
		}
		if err == nil || pt != nil {
			t.Fatalf("tampered envelope returned plaintext (err=%v)", err)
		}
	})
}
