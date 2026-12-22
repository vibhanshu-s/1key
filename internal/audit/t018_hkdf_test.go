package audit

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode: %v", err)
	}
	return b
}

func t018VectorRoot() []byte {
	root := make([]byte, 32)
	for i := range root {
		root[i] = byte(i)
	}
	return root
}

func TestT018HKDFLabelsAndVectors(t *testing.T) {
	root := t018VectorRoot()

	if AuditRootHKDFSalt != "1API/audit/root-hkdf-salt-v1" {
		t.Fatalf("AuditRootHKDFSalt = %q", AuditRootHKDFSalt)
	}
	if RootKeySize != 32 {
		t.Fatalf("RootKeySize = %d", RootKeySize)
	}

	wantLabels := map[uint64]string{
		1: "1API/audit/signing/Ed25519/key-v1",
		2: "1API/audit/signing/Ed25519/key-v2",
		9: "1API/audit/signing/Ed25519/key-v9",
	}
	for version, want := range wantLabels {
		got, err := SigningKeyInfoLabel(version)
		if err != nil {
			t.Fatalf("SigningKeyInfoLabel(%d): %v", version, err)
		}
		if got != want {
			t.Errorf("SigningKeyInfoLabel(%d) = %q, want %q", version, got, want)
		}
	}
	for _, fn := range []func(uint64) (string, error){SigningKeyInfoLabel} {
		if _, err := fn(0); err == nil {
			t.Errorf("label version 0 accepted")
		}
	}

	// Deterministic HKDF-SHA-256 vectors.
	wantSeeds := map[uint64]string{
		1: "fad5259029fea2511c0411f83f7aee2c5984b3965e47c29af99e43f2e60c3b60",
		2: "da3c1942d1b4106d17b554df5a0f1060fe88a11b980b6b0c479daa4af000596b",
	}
	for version, wantHex := range wantSeeds {
		got, err := DeriveSigningSeed(root, version)
		if err != nil {
			t.Fatalf("DeriveSigningSeed(%d): %v", version, err)
		}
		if gotHex := hex.EncodeToString(got); gotHex != wantHex {
			t.Errorf("DeriveSigningSeed(%d) = %s, want %s", version, gotHex, wantHex)
		}
		if len(got) != ed25519.SeedSize {
			t.Errorf("seed length = %d, want %d", len(got), ed25519.SeedSize)
		}
	}

	// Purpose, algorithm and version separation: every derived key is distinct.
	sign1, _ := DeriveSigningSeed(root, 1)
	sign2, _ := DeriveSigningSeed(root, 2)
	all := [][]byte{sign1, sign2}
	for i := 0; i < len(all); i++ {
		for j := i + 1; j < len(all); j++ {
			if bytes.Equal(all[i], all[j]) {
				t.Fatalf("derived keys %d and %d are identical", i, j)
			}
		}
	}
}

func TestT018HKDFRejectsInvalidInputsAndDoesNotMutateRoot(t *testing.T) {
	root := t018VectorRoot()
	rootCopy := append([]byte(nil), root...)

	for _, bad := range [][]byte{nil, {}, make([]byte, 31), make([]byte, 33), make([]byte, 64)} {
		if _, err := DeriveSigningSeed(bad, 1); err == nil {
			t.Errorf("DeriveSigningSeed accepted root length %d", len(bad))
		}
		if _, err := DeriveSigningKey(bad, 1); err == nil {
			t.Errorf("DeriveSigningKey accepted root length %d", len(bad))
		}
	}
	for _, fn := range []func([]byte, uint64) ([]byte, error){DeriveSigningSeed} {
		if _, err := fn(root, 0); err == nil {
			t.Errorf("derivation accepted key version 0")
		}
	}
	if _, err := DeriveSigningKey(root, 0); err == nil {
		t.Errorf("DeriveSigningKey accepted key version 0")
	}
	if _, err := DeriveSigningSeed(root, 1); err != nil {
		t.Fatalf("DeriveSigningSeed: %v", err)
	}
	if !bytes.Equal(root, rootCopy) {
		t.Fatalf("root slice was mutated by derivation")
	}
}

func TestT018SigningKeyFromRootAndRFC8032Vector(t *testing.T) {
	root := t018VectorRoot()
	priv, err := DeriveSigningKey(root, 1)
	if err != nil {
		t.Fatalf("DeriveSigningKey: %v", err)
	}
	if len(priv) != ed25519.PrivateKeySize {
		t.Fatalf("private key length = %d", len(priv))
	}
	wantPub := "c68bde56e73658c8174f4406a263347c8da4e8e5c21357a71642cc5e96dd35b9"
	if got := hex.EncodeToString(priv.Public().(ed25519.PublicKey)); got != wantPub {
		t.Errorf("derived public key = %s, want %s", got, wantPub)
	}
	// Deterministic re-derivation.
	priv2, err := DeriveSigningKey(root, 1)
	if err != nil {
		t.Fatalf("DeriveSigningKey second: %v", err)
	}
	if !bytes.Equal(priv, priv2) {
		t.Errorf("Ed25519 derivation is not deterministic")
	}
	privV2, err := DeriveSigningKey(root, 2)
	if err != nil {
		t.Fatalf("DeriveSigningKey v2: %v", err)
	}
	if bytes.Equal(priv.Public().(ed25519.PublicKey), privV2.Public().(ed25519.PublicKey)) {
		t.Errorf("key version 1 and 2 derived identical public keys")
	}

	// RFC 8032 section 7.1 test vector 1 (seed, public key, signature of "").
	rfcSeed := mustHex(t, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	rfcPriv, err := ed25519KeyFromSeed(rfcSeed)
	if err != nil {
		t.Fatalf("ed25519KeyFromSeed: %v", err)
	}
	if got := hex.EncodeToString(rfcPriv.Public().(ed25519.PublicKey)); got != "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a" {
		t.Errorf("RFC 8032 public key = %s", got)
	}
	wantSig := "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
	if got := hex.EncodeToString(ed25519.Sign(rfcPriv, nil)); got != wantSig {
		t.Errorf("RFC 8032 signature = %s, want %s", got, wantSig)
	}
	if !ed25519.Verify(rfcPriv.Public().(ed25519.PublicKey), nil, ed25519.Sign(rfcPriv, nil)) {
		t.Errorf("RFC 8032 signature failed verification")
	}
	if _, err := ed25519KeyFromSeed(make([]byte, 31)); err == nil {
		t.Errorf("ed25519KeyFromSeed accepted short seed")
	}
}

func TestT018HKDFRFC5869WrapperVector(t *testing.T) {
	// RFC 5869 test case 1 (SHA-256, L=42).
	ikm := bytes.Repeat([]byte{0x0b}, 22)
	salt := mustHex(t, "000102030405060708090a0b0c")
	info := mustHex(t, "f0f1f2f3f4f5f6f7f8f9")
	got, err := hkdfSHA256(ikm, salt, info, 42)
	if err != nil {
		t.Fatalf("hkdfSHA256: %v", err)
	}
	want := "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
	if hex.EncodeToString(got) != want {
		t.Errorf("RFC 5869 output = %s, want %s", hex.EncodeToString(got), want)
	}
	for _, n := range []int{0, -1, 8161} {
		if _, err := hkdfSHA256(ikm, salt, info, n); err == nil {
			t.Errorf("hkdfSHA256 accepted output length %d", n)
		}
	}
}

func TestT018DerivationErrorsDoNotLeakSecrets(t *testing.T) {
	root := t018VectorRoot()
	seed, _ := DeriveSigningSeed(root, 1)
	rootHex := hex.EncodeToString(root)
	seedHex := hex.EncodeToString(seed)
	_, err := DeriveSigningSeed(make([]byte, 5), 0)
	if err == nil {
		t.Fatal("expected error")
	}
	msg := err.Error()
	for _, secret := range []string{rootHex, seedHex, canarySecret} {
		if strings.Contains(msg, secret) {
			t.Errorf("derivation error leaked secret: %v", err)
		}
	}
	if !errors.Is(err, ErrInvalidInput) && !errors.Is(err, ErrKeyMetadata) {
		t.Errorf("error = %v, want typed fail-closed error", err)
	}
}
