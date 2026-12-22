package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestT018Argon2idKDFProductionVectorAndValidation(t *testing.T) {
	kdf := NewArgon2idKDF()
	if kdf == nil {
		t.Fatal("NewArgon2idKDF returned nil")
	}
	if got := kdf.Algorithm(); got != Argon2idAlgorithm {
		t.Errorf("Argon2idKDF.Algorithm() = %q, want %q", got, Argon2idAlgorithm)
	}
	if got := kdf.Version(); got != 19 {
		t.Errorf("Argon2idKDF.Version() = %d, want 19", got)
	}
	if Argon2idVersionValue != 19 {
		t.Errorf("Argon2idVersionValue = %d, want 19", Argon2idVersionValue)
	}
	params := Argon2idParams{MemoryKiB: 65536, Time: 3, Parallelism: 1}
	pass := []byte("password")
	salt := []byte("somesalt12345678")
	got, err := kdf.DeriveKey(pass, salt, params)
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	if len(got) != 32 {
		t.Fatalf("derived length = %d, want 32", len(got))
	}
	// Vector computed independently with OpenSSL 3.6 ARGON2ID and
	// golang.org/x/crypto/argon2 v0.62.0 argon2.IDKey (version 19).
	want := "546b74c705111461412224204164aa4d03739825f3d0b90a9061bbcc3af04ff9"
	if hex.EncodeToString(got) != want {
		t.Errorf("Argon2id vector = %s, want %s", hex.EncodeToString(got), want)
	}
	again, err := kdf.DeriveKey(pass, salt, params)
	if err != nil || !bytes.Equal(got, again) {
		t.Errorf("Argon2id derivation not deterministic: %v", err)
	}
	otherSalt, err := kdf.DeriveKey(pass, []byte("othersalt1234567"), params)
	if err != nil || bytes.Equal(got, otherSalt) {
		t.Errorf("different salt produced same key or error: %v", err)
	}

	badCases := []struct {
		name string
		pass []byte
		salt []byte
		p    Argon2idParams
	}{
		{"empty passphrase", nil, salt, params},
		{"short salt", pass, make([]byte, 15), params},
		{"low memory", pass, salt, Argon2idParams{MemoryKiB: 65535, Time: 3, Parallelism: 1}},
		{"low time", pass, salt, Argon2idParams{MemoryKiB: 65536, Time: 2, Parallelism: 1}},
		{"zero parallelism", pass, salt, Argon2idParams{MemoryKiB: 65536, Time: 3, Parallelism: 0}},
		{"over max memory", pass, salt, Argon2idParams{MemoryKiB: Argon2idMaxMemoryKiB + 1, Time: 3, Parallelism: 1}},
		{"over max time", pass, salt, Argon2idParams{MemoryKiB: 65536, Time: Argon2idMaxTime + 1, Parallelism: 1}},
		{"over max parallelism", pass, salt, Argon2idParams{MemoryKiB: 65536, Time: 3, Parallelism: Argon2idMaxParallelism + 1}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := kdf.DeriveKey(tc.pass, tc.salt, tc.p)
			if err == nil {
				t.Fatalf("DeriveKey accepted invalid params (%s)", tc.name)
			}
			if !errors.Is(err, ErrProviderFailed) {
				t.Errorf("error = %v, want ErrProviderFailed", err)
			}
			if strings.Contains(err.Error(), "password") || strings.Contains(err.Error(), canarySecret) {
				t.Errorf("KDF error leaked input: %v", err)
			}
		})
	}
}

func TestT018ProductionArgon2idPassphraseRootProvider(t *testing.T) {
	dir := t.TempDir()
	pass := []byte("CANARY-PASSPHRASE-prod-argon2id")
	p, err := NewPassphraseRootProvider(dir, pass)
	if err != nil {
		t.Fatalf("NewPassphraseRootProvider: %v", err)
	}
	ctx := context.Background()
	root := bytes.Repeat([]byte{0x4d}, RootKeySize)
	if err := p.CreateRoot(ctx, RootRecord{RootLineage: "lineage-prod", Root: root}); err != nil {
		t.Fatalf("CreateRoot: %v", err)
	}
	path, err := PassphraseRootItemPath(dir)
	if err != nil {
		t.Fatalf("PassphraseRootItemPath: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read item: %v", err)
	}
	if bytes.Contains(raw, root) || bytes.Contains(raw, pass) {
		t.Errorf("wrapped root file contains plaintext material")
	}
	var item map[string]any
	if err := json.Unmarshal(raw, &item); err != nil {
		t.Fatalf("parse item: %v", err)
	}
	kdf := item["kdf"].(map[string]any)
	if kdf["id"] != Argon2idAlgorithm || kdf["version"].(float64) != 19 ||
		kdf["memory_kib"].(float64) < 65536 || kdf["time"].(float64) < 3 ||
		kdf["parallelism"].(float64) < 1 {
		t.Errorf("production KDF header params = %v", kdf)
	}
	salt, err := base64.StdEncoding.DecodeString(kdf["salt"].(string))
	if err != nil || len(salt) < 16 {
		t.Errorf("production KDF salt invalid: len=%d err=%v", len(salt), err)
	}
	loaded, err := p.LoadRoot(ctx)
	if err != nil {
		t.Fatalf("LoadRoot: %v", err)
	}
	if loaded.RootLineage != "lineage-prod" || !bytes.Equal(loaded.Root, root) {
		t.Errorf("LoadRoot mismatch")
	}
	wrong, err := NewPassphraseRootProvider(dir, []byte("wrong-CANARY-passphrase"))
	if err != nil {
		t.Fatalf("wrong pass provider: %v", err)
	}
	if _, err := wrong.LoadRoot(ctx); !errors.Is(err, ErrProviderLocked) {
		t.Errorf("wrong passphrase error = %v, want ErrProviderLocked", err)
	}

	// Read-time parameter validation: parameters below ADR-007/PQC minimums
	// are rejected before any KDF/AEAD work.
	var tampered map[string]any
	if err := json.Unmarshal(raw, &tampered); err != nil {
		t.Fatalf("unmarshal item: %v", err)
	}
	tampered["kdf"].(map[string]any)["memory_kib"] = float64(65535)
	out, err := json.Marshal(tampered)
	if err != nil {
		t.Fatalf("marshal tampered item: %v", err)
	}
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatalf("write tampered item: %v", err)
	}
	if _, err := p.LoadRoot(ctx); !errors.Is(err, ErrWrappedRootInvalid) {
		t.Errorf("low-memory wrapped item error = %v, want ErrWrappedRootInvalid", err)
	}

	if _, err := NewPassphraseRootProvider("", pass); err == nil {
		t.Errorf("production constructor accepted empty data dir")
	}
	if _, err := NewPassphraseRootProvider(dir, nil); err == nil {
		t.Errorf("production constructor accepted empty passphrase")
	}
}

func TestT018VerifierRequiresOldRotationSignature(t *testing.T) {
	base := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	key1 := newTestKey(t, 1, "lineage-1")
	key2 := newTestKey(t, 2, "lineage-1")
	stmt := RotationStatement{
		StatementVersion: RotationStatementVersionValue,
		KeyPurpose:       KeyPurposeSigning,
		OldKeyVersion:    1,
		NewKeyVersion:    2,
		OldAlgorithm:     AlgorithmEd25519,
		NewAlgorithm:     AlgorithmEd25519,
		NewPublicKey:     key2.pub,
		RootLineage:      "lineage-1",
		Reason:           "scheduled",
		Disposition:      RotationDispositionRetired,
	}
	msg, err := RotationSigningMessage(stmt)
	if err != nil {
		t.Fatalf("RotationSigningMessage: %v", err)
	}
	validEvent := RotationEvent{
		Statement:    stmt,
		OldSignature: ed25519.Sign(key1.priv, msg),
		NewSignature: ed25519.Sign(key2.priv, msg),
	}
	validDetails, err := EncodeRotationEvent(validEvent)
	if err != nil {
		t.Fatalf("EncodeRotationEvent: %v", err)
	}
	oldSigB64 := base64.StdEncoding.EncodeToString(validEvent.OldSignature)
	_, attackerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("attacker key: %v", err)
	}
	wrongOldEvent := validEvent
	wrongOldEvent.OldSignature = ed25519.Sign(attackerPriv, msg)
	wrongOldDetails, err := EncodeRotationEvent(wrongOldEvent)
	if err != nil {
		t.Fatalf("EncodeRotationEvent attacker old sig: %v", err)
	}
	// New key signing the old slot fails authorization even though it proves
	// possession of the new key.
	newInOldSlotEvent := validEvent
	newInOldSlotEvent.OldSignature = ed25519.Sign(key2.priv, msg)
	newInOldSlotDetails, err := EncodeRotationEvent(newInOldSlotEvent)
	if err != nil {
		t.Fatalf("EncodeRotationEvent new-in-old: %v", err)
	}

	cases := []struct {
		name    string
		details string
	}{
		{
			name:    "missing old signature field",
			details: strings.Replace(validDetails, `,"old_signature":"`+oldSigB64+`"`, ``, 1),
		},
		{
			name:    "null old signature",
			details: strings.Replace(validDetails, `"old_signature":"`+oldSigB64+`"`, `"old_signature":null`, 1),
		},
		{
			name:    "empty old signature",
			details: strings.Replace(validDetails, `"old_signature":"`+oldSigB64+`"`, `"old_signature":""`, 1),
		},
		{
			name:    "short old signature",
			details: strings.Replace(validDetails, `"old_signature":"`+oldSigB64+`"`, `"old_signature":"AAAA"`, 1),
		},
		{
			name:    "bad old signature",
			details: wrongOldDetails,
		},
		{
			name:    "new key used in old slot",
			details: newInOldSlotDetails,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.details == validDetails {
				t.Fatal("test setup did not mutate old signature")
			}
			if _, err := ParseRotationEvent(tc.details); !errors.Is(err, ErrInvalidRotation) && tc.name != "bad old signature" && tc.name != "new key used in old slot" {
				t.Errorf("ParseRotationEvent error = %v, want ErrInvalidRotation", err)
			}
			st := migratedStore(t)
			a := mustNewAppender(t, &staticSigner{key: key1.signingKey()})
			mustAppend(t, a, st, Event{
				Timestamp: base, EventType: EventKeyRotation, Actor: "admin",
				ScopeOrg: "org-1", Purpose: KeyRowPurposeRotation, Details: tc.details,
			})
			resolver := &mapResolver{keys: map[uint64]KeyMetadata{
				1: key1.metadata(KeyStatusRetired),
				2: key2.metadata(KeyStatusActive),
			}}
			v := mustNewVerifier(t, resolver)
			_, err := v.Verify(context.Background(), st)
			if err == nil {
				t.Fatalf("Verify accepted rotation with %s", tc.name)
			}
			if !errors.Is(err, ErrInvalidRotation) {
				t.Errorf("Verify error = %v, want ErrInvalidRotation", err)
			}
		})
	}

	// Control: valid dual-signed rotation (old authorizes, new proves
	// possession) verifies.
	st := migratedStore(t)
	a := mustNewAppender(t, &staticSigner{key: key1.signingKey()})
	mustAppend(t, a, st, Event{
		Timestamp: base, EventType: EventKeyRotation, Actor: "admin",
		ScopeOrg: "org-1", Purpose: KeyRowPurposeRotation, Details: validDetails,
	})
	resolver := &mapResolver{keys: map[uint64]KeyMetadata{
		1: key1.metadata(KeyStatusRetired),
		2: key2.metadata(KeyStatusActive),
	}}
	if report, err := mustNewVerifier(t, resolver).Verify(context.Background(), st); err != nil || report.Rows != 1 {
		t.Errorf("valid dual-signed rotation verify = %+v err=%v", report, err)
	}

	if _, err := EncodeRotationEvent(RotationEvent{Statement: stmt, OldSignature: nil, NewSignature: validEvent.NewSignature}); !errors.Is(err, ErrInvalidRotation) {
		t.Errorf("EncodeRotationEvent accepted missing old signature")
	}
	if _, err := EncodeRotationEvent(RotationEvent{Statement: stmt, OldSignature: []byte{}, NewSignature: validEvent.NewSignature}); !errors.Is(err, ErrInvalidRotation) {
		t.Errorf("EncodeRotationEvent accepted empty old signature")
	}
}
