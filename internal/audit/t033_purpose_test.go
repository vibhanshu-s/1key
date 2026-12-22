package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// statement key_purpose=audit_export/non-signing values rejected at
// creation, parse and verifier.
func TestT03304_AuditExportPurposeRejectedAtCreationParseVerify(t *testing.T) {
	values := []string{keyPurposeOther, "custom", "", "Audit_Signing", " audit_signing", "audit-key-rotation"}
	for _, v := range values {
		t.Run("value:"+v, func(t *testing.T) {
			ev := t033FixedEvent(RotationDispositionRetired)
			ev.Statement.KeyPurpose = v
			if _, err := RotationSigningMessage(ev.Statement); !errors.Is(err, ErrUnknownKeyPurpose) {
				t.Fatalf("creation message error = %v, want ErrUnknownKeyPurpose", err)
			}
			if _, err := EncodeRotationEvent(ev); !errors.Is(err, ErrUnknownKeyPurpose) {
				t.Fatalf("creation encode error = %v, want ErrUnknownKeyPurpose", err)
			}
			base, err := EncodeRotationEvent(t033FixedEvent(RotationDispositionRetired))
			if err != nil {
				t.Fatalf("EncodeRotationEvent baseline: %v", err)
			}
			m := t033WireMap(t, base)
			m["key_purpose"] = v
			raw := t033MarshalMap(t, m)
			if _, err := ParseRotationEvent(raw); !errors.Is(err, ErrUnknownKeyPurpose) {
				t.Fatalf("parse error = %v, want ErrUnknownKeyPurpose", err)
			}
			st := migratedStore(t)
			key1 := newTestKey(t, 1, "lineage-1")
			a := mustNewAppender(t, &staticSigner{key: key1.signingKey()})
			mustAppend(t, a, st, Event{
				Timestamp: time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC),
				EventType: EventKeyRotation, Actor: "admin", ScopeOrg: "org-1",
				Purpose: KeyRowPurposeRotation, Details: raw,
			})
			v := mustNewVerifier(t, &mapResolver{keys: map[uint64]KeyMetadata{1: key1.metadata(KeyStatusActive)}})
			if _, err := v.Verify(context.Background(), st); !errors.Is(err, ErrUnknownKeyPurpose) {
				t.Fatalf("verify error = %v, want ErrUnknownKeyPurpose", err)
			}
		})
	}
}

// strict ParseRotationEvent rejection matrix including legacy v1 and
// duplicate JSON keys (last-wins must never be accepted).
func TestT03305_ParseRotationEventStrictRejections(t *testing.T) {
	baseEv := t033FixedEvent(RotationDispositionRetired)
	base, err := EncodeRotationEvent(baseEv)
	if err != nil {
		t.Fatalf("EncodeRotationEvent: %v", err)
	}
	mutate := func(fn func(map[string]any)) string {
		m := t033WireMap(t, base)
		fn(m)
		return t033MarshalMap(t, m)
	}
	cases := []struct {
		name string
		raw  string
		want error
	}{
		{"legacy v1 shape", t033LegacyV1Details(t), ErrLegacyRotationStatementUnsupported},
		{"statement version 0", mutate(func(m map[string]any) { m["statement_version"] = 0 }), ErrUnsupportedRotationStatementVersion},
		{"statement version 1", mutate(func(m map[string]any) { m["statement_version"] = 1 }), ErrUnsupportedRotationStatementVersion},
		{"statement version 3", mutate(func(m map[string]any) { m["statement_version"] = 3 }), ErrUnsupportedRotationStatementVersion},
		{"key purpose custom", mutate(func(m map[string]any) { m["key_purpose"] = "custom" }), ErrUnknownKeyPurpose},
		{"key purpose audit_export", mutate(func(m map[string]any) { m["key_purpose"] = keyPurposeOther }), ErrUnknownKeyPurpose},
		{"key purpose absent", mutate(func(m map[string]any) { delete(m, "key_purpose") }), ErrUnknownKeyPurpose},
		{"disposition empty", mutate(func(m map[string]any) { m["disposition"] = "" }), ErrInvalidRotationDisposition},
		{"disposition active", mutate(func(m map[string]any) { m["disposition"] = "active" }), ErrInvalidRotationDisposition},
		{"disposition unknown", mutate(func(m map[string]any) { m["disposition"] = "withdrawn" }), ErrInvalidRotationDisposition},
		{"disposition mixed case", mutate(func(m map[string]any) { m["disposition"] = "Retired" }), ErrInvalidRotationDisposition},
		{"unknown field", mutate(func(m map[string]any) { m["extra"] = true }), ErrInvalidRotation},
		{"trailing data", base + `{}`, ErrInvalidRotation},
		{"populated reserved", mutate(func(m map[string]any) { m["dual_sig_reserved"] = []any{map[string]any{"alg": "ML-DSA"}} }), ErrInvalidRotation},
		{"duplicate statement_version", strings.Replace(base, `"statement_version":2`, `"statement_version":1,"statement_version":2`, 1), ErrInvalidRotation},
		{"duplicate key_purpose", strings.Replace(base, `"key_purpose":"audit_signing"`, `"key_purpose":"audit_export","key_purpose":"audit_signing"`, 1), ErrInvalidRotation},
		{"duplicate disposition last-wins valid", strings.Replace(base, `"disposition":"retired"`, `"disposition":"revoked","disposition":"retired"`, 1), ErrInvalidRotation},
		{"duplicate disposition last-wins other", strings.Replace(base, `"disposition":"retired"`, `"disposition":"retired","disposition":"revoked"`, 1), ErrInvalidRotation},
		{"duplicate reason", strings.Replace(base, `"reason":"scheduled"`, `"reason":"decoy","reason":"scheduled"`, 1), ErrInvalidRotation},
		{"duplicate old signature", strings.Replace(base, `"old_signature":"`, `"old_signature":"AAAA","old_signature":"`, 1), ErrInvalidRotation},
		{"duplicate new signature", strings.Replace(base, `"new_signature":"`, `"new_signature":"AAAA","new_signature":"`, 1), ErrInvalidRotation},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.raw == base && tc.name != "legacy v1 shape" {
				t.Fatal("test setup did not mutate wire")
			}
			_, err := ParseRotationEvent(tc.raw)
			if err == nil {
				t.Fatalf("ParseRotationEvent accepted invalid payload")
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want errors.Is(%v)", err, tc.want)
			}
			if errors.Is(err, ErrLegacyRotationStatementUnsupported) && tc.name != "legacy v1 shape" {
				t.Fatalf("generic failure classified as legacy")
			}
		})
	}
}

// canonical v2 golden vectors, round-trip, mutation invalidation,
// v1/v2 domain separation and explicit duplicate-key rejection.
func TestT03306_CanonicalV2VectorsDomainSeparationAndMutation(t *testing.T) {
	const retiredMsgHex = "00000016314150492d61756469742d726f746174696f6e2d763200000008000000000000000200000008000000000000000100000008000000000000000200000007456432353531390000000745643235353139000000200102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20000000096c696e656167652d31000000097363686564756c65640000000d61756469745f7369676e696e670000000772657469726564"
	const revokedMsgHex = "00000016314150492d61756469742d726f746174696f6e2d763200000008000000000000000200000008000000000000000100000008000000000000000200000007456432353531390000000745643235353139000000200102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20000000096c696e656167652d31000000097363686564756c65640000000d61756469745f7369676e696e67000000077265766f6b6564"
	const retiredWire = `{"statement_version":2,"key_purpose":"audit_signing","old_key_version":1,"new_key_version":2,"old_algorithm":"Ed25519","new_algorithm":"Ed25519","new_public_key":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=","root_lineage":"lineage-1","reason":"scheduled","disposition":"retired","old_signature":"qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqg==","new_signature":"u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7uw==","dual_sig_reserved":null}`
	const revokedWire = `{"statement_version":2,"key_purpose":"audit_signing","old_key_version":1,"new_key_version":2,"old_algorithm":"Ed25519","new_algorithm":"Ed25519","new_public_key":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=","root_lineage":"lineage-1","reason":"scheduled","disposition":"revoked","old_signature":"qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqg==","new_signature":"u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7uw==","dual_sig_reserved":null}`

	for _, tc := range []struct {
		disp RotationDisposition
		msg  string
		wire string
	}{
		{RotationDispositionRetired, retiredMsgHex, retiredWire},
		{RotationDispositionRevoked, revokedMsgHex, revokedWire},
	} {
		t.Run(string(tc.disp), func(t *testing.T) {
			ev := t033FixedEvent(tc.disp)
			msg, err := RotationSigningMessage(ev.Statement)
			if err != nil {
				t.Fatalf("RotationSigningMessage: %v", err)
			}
			if got := hex.EncodeToString(msg); got != tc.msg {
				t.Fatalf("signing message =\n%s\nwant\n%s", got, tc.msg)
			}
			if len(msg) != 174 {
				t.Fatalf("signing message length = %d, want 174", len(msg))
			}
			details, err := EncodeRotationEvent(ev)
			if err != nil {
				t.Fatalf("EncodeRotationEvent: %v", err)
			}
			if details != tc.wire {
				t.Fatalf("wire =\n%s\nwant\n%s", details, tc.wire)
			}
			parsed, err := ParseRotationEvent(details)
			if err != nil {
				t.Fatalf("ParseRotationEvent: %v", err)
			}
			if parsed.Statement.StatementVersion != 2 || parsed.Statement.KeyPurpose != KeyPurposeSigning ||
				parsed.Statement.Disposition != tc.disp || parsed.Statement.Reason != ev.Statement.Reason ||
				!bytes.Equal(parsed.Statement.NewPublicKey, ev.Statement.NewPublicKey) ||
				!bytes.Equal(parsed.OldSignature, ev.OldSignature) || !bytes.Equal(parsed.NewSignature, ev.NewSignature) {
				t.Fatalf("round-trip mismatch: %+v", parsed)
			}
		})
	}

	// Mutating disposition/key_purpose/any field breaks signatures.
	key1 := newTestKey(t, 1, "lineage-1")
	key2 := newTestKey(t, 2, "lineage-1")
	stmt := t033Statement(1, 2, "lineage-1", "scheduled", key2.pub, RotationDispositionRetired)
	msg, err := RotationSigningMessage(stmt)
	if err != nil {
		t.Fatalf("RotationSigningMessage: %v", err)
	}
	oldSig := ed25519.Sign(key1.priv, msg)
	newSig := ed25519.Sign(key2.priv, msg)
	mutations := map[string]func(*RotationStatement){
		"disposition": func(s *RotationStatement) { s.Disposition = RotationDispositionRevoked },
		"key_purpose": func(s *RotationStatement) { s.KeyPurpose = keyPurposeOther },
		"reason":      func(s *RotationStatement) { s.Reason = "other" },
		"root_lineage": func(s *RotationStatement) {
			s.RootLineage = "lineage-2"
		},
		"new_public_key": func(s *RotationStatement) {
			other := newTestKey(t, 2, "lineage-1")
			s.NewPublicKey = other.pub
		},
		"old_key_version": func(s *RotationStatement) {
			s.OldKeyVersion = 2
			s.NewKeyVersion = 3
		},
	}
	for name, mutate := range mutations {
		t.Run("mutate "+name, func(t *testing.T) {
			m := stmt
			mutate(&m)
			mutMsg, merr := RotationSigningMessage(m)
			if merr != nil {
				// Invalid enum/purpose/version mutations fail closed at message creation.
				return
			}
			if bytes.Equal(mutMsg, msg) {
				t.Fatal("mutated statement produced identical message")
			}
			if ed25519.Verify(key1.pub, mutMsg, oldSig) || ed25519.Verify(key2.pub, mutMsg, newSig) {
				t.Fatal("signature verified over mutated statement")
			}
		})
	}

	// v1-message signatures do not verify a v2 statement and vice versa.
	v1Msg, err := t033LegacyV1SigningMessage(stmt)
	if err != nil {
		t.Fatalf("legacy v1 message: %v", err)
	}
	if bytes.Equal(v1Msg, msg) {
		t.Fatal("v1 and v2 messages must differ")
	}
	v1Old := ed25519.Sign(key1.priv, v1Msg)
	v1New := ed25519.Sign(key2.priv, v1Msg)
	if ed25519.Verify(key1.pub, msg, v1Old) || ed25519.Verify(key2.pub, msg, v1New) {
		t.Fatal("v1-message signature verified over v2 message")
	}
	if ed25519.Verify(key1.pub, v1Msg, oldSig) || ed25519.Verify(key2.pub, v1Msg, newSig) {
		t.Fatal("v2-message signature verified over v1 message")
	}
	// Verifier rejects a row with v2 fields signed over the legacy v1 message.
	st := migratedStore(t)
	a := mustNewAppender(t, &staticSigner{key: key1.signingKey()})
	ev := RotationEvent{Statement: stmt, OldSignature: v1Old, NewSignature: v1New}
	details, err := EncodeRotationEvent(ev)
	if err != nil {
		t.Fatalf("EncodeRotationEvent v1-signed: %v", err)
	}
	mustAppend(t, a, st, rotationInputEvent(t, time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC), ev))
	resolver := &mapResolver{keys: map[uint64]KeyMetadata{
		1: key1.metadata(KeyStatusRetired), 2: key2.metadata(KeyStatusActive),
	}}
	if _, err := mustNewVerifier(t, resolver).Verify(context.Background(), st); !errors.Is(err, ErrInvalidRotation) {
		t.Fatalf("v1-signed v2 row verify error = %v, want ErrInvalidRotation", err)
	}
	_ = details

	// Explicit duplicate-key vector rejected; default encoding/json last-wins
	// baseline must not be relied on.
	dup := strings.Replace(retiredWire, `"disposition":"retired"`, `"disposition":"revoked","disposition":"retired"`, 1)
	if _, err := ParseRotationEvent(dup); !errors.Is(err, ErrInvalidRotation) {
		t.Fatalf("duplicate-key vector error = %v, want ErrInvalidRotation", err)
	}
	var generic map[string]any
	if err := json.Unmarshal([]byte(dup), &generic); err != nil {
		t.Fatalf("encoding/json negative control rejected duplicate: %v", err)
	}
	if generic["disposition"] != "retired" {
		t.Fatalf("encoding/json last-wins disposition = %v, want retired", generic["disposition"])
	}
}

// canonical/golden negative vectors fail closed with typed errors.
func TestT03320_CanonicalNegativeVectors(t *testing.T) {
	base, err := EncodeRotationEvent(t033FixedEvent(RotationDispositionRetired))
	if err != nil {
		t.Fatalf("EncodeRotationEvent: %v", err)
	}
	mut := func(fn func(map[string]any)) string {
		m := t033WireMap(t, base)
		fn(m)
		return t033MarshalMap(t, m)
	}
	cases := []struct {
		name string
		raw  string
		want error
	}{
		{"legacy v1 not inferred retired", t033LegacyV1Details(t), ErrLegacyRotationStatementUnsupported},
		{"custom purpose vector", mut(func(m map[string]any) { m["key_purpose"] = "custom" }), ErrUnknownKeyPurpose},
		{"export purpose vector", mut(func(m map[string]any) { m["key_purpose"] = keyPurposeOther }), ErrUnknownKeyPurpose},
		{"empty purpose vector", mut(func(m map[string]any) { m["key_purpose"] = "" }), ErrUnknownKeyPurpose},
		{"disposition active", mut(func(m map[string]any) { m["disposition"] = "active" }), ErrInvalidRotationDisposition},
		{"disposition empty", mut(func(m map[string]any) { m["disposition"] = "" }), ErrInvalidRotationDisposition},
		{"disposition unknown", mut(func(m map[string]any) { m["disposition"] = "destroyed" }), ErrInvalidRotationDisposition},
		{"wrong statement_version 0", mut(func(m map[string]any) { m["statement_version"] = 0 }), ErrUnsupportedRotationStatementVersion},
		{"wrong statement_version 1", mut(func(m map[string]any) { m["statement_version"] = 1 }), ErrUnsupportedRotationStatementVersion},
		{"wrong statement_version 3", mut(func(m map[string]any) { m["statement_version"] = 3 }), ErrUnsupportedRotationStatementVersion},
		{"duplicate disposition", strings.Replace(base, `"disposition":"retired"`, `"disposition":"revoked","disposition":"retired"`, 1), ErrInvalidRotation},
		{"duplicate statement_version", strings.Replace(base, `"statement_version":2`, `"statement_version":1,"statement_version":2`, 1), ErrInvalidRotation},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseRotationEvent(tc.raw); err == nil || !errors.Is(err, tc.want) {
				t.Fatalf("ParseRotationEvent error = %v, want %v", err, tc.want)
			}
		})
	}
}

// standalone strict-parser duplicate-key vectors with encoding/json
// last-wins negative control.
func TestT03325_StrictParserDuplicateKeyVectors(t *testing.T) {
	base, err := EncodeRotationEvent(t033FixedEvent(RotationDispositionRetired))
	if err != nil {
		t.Fatalf("EncodeRotationEvent: %v", err)
	}
	oldB64 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xaa}, 64))
	newB64 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xbb}, 64))
	replace := func(s, old, next string) string {
		if !strings.Contains(s, old) {
			t.Fatalf("test setup missing %s", old)
		}
		return strings.Replace(s, old, next, 1)
	}
	vectors := []struct {
		name string
		raw  string
		last map[string]any
	}{
		{
			"duplicate disposition last retired",
			replace(base, `"disposition":"retired"`, `"disposition":"revoked","disposition":"retired"`),
			map[string]any{"disposition": "retired"},
		},
		{
			"duplicate disposition last revoked",
			replace(base, `"disposition":"retired"`, `"disposition":"retired","disposition":"revoked"`),
			map[string]any{"disposition": "revoked"},
		},
		{
			"duplicate key_purpose last valid",
			replace(base, `"key_purpose":"audit_signing"`, `"key_purpose":"audit_export","key_purpose":"audit_signing"`),
			map[string]any{"key_purpose": "audit_signing"},
		},
		{
			"duplicate statement_version last valid",
			replace(base, `"statement_version":2`, `"statement_version":1,"statement_version":2`),
			map[string]any{"statement_version": float64(2)},
		},
		{
			"duplicate reason last scheduled",
			replace(base, `"reason":"scheduled"`, `"reason":"decoy","reason":"scheduled"`),
			map[string]any{"reason": "scheduled"},
		},
		{
			"duplicate old_signature last valid",
			replace(base, `"old_signature":"`+oldB64+`"`, `"old_signature":"AAAA","old_signature":"`+oldB64+`"`),
			map[string]any{"old_signature": oldB64},
		},
		{
			"duplicate new_signature last valid",
			replace(base, `"new_signature":"`+newB64+`"`, `"new_signature":"AAAA","new_signature":"`+newB64+`"`),
			map[string]any{"new_signature": newB64},
		},
	}
	for _, tc := range vectors {
		t.Run(tc.name, func(t *testing.T) {
			// Negative control: Go encoding/json accepts duplicate keys with
			// last-wins semantics.
			var generic map[string]any
			if err := json.Unmarshal([]byte(tc.raw), &generic); err != nil {
				t.Fatalf("encoding/json negative control rejected duplicate: %v", err)
			}
			for k, want := range tc.last {
				if generic[k] != want {
					t.Fatalf("encoding/json last-wins %s = %v, want %v", k, generic[k], want)
				}
			}
			if _, err := ParseRotationEvent(tc.raw); !errors.Is(err, ErrInvalidRotation) {
				t.Fatalf("strict parser error = %v, want ErrInvalidRotation", err)
			}
		})
	}
	// Duplicate/unknown fields vectors.
	dupUnknown := strings.Replace(base, `{`, `{"extra":1,"extra":1,`, 1)
	if _, err := ParseRotationEvent(dupUnknown); !errors.Is(err, ErrInvalidRotation) {
		t.Fatalf("duplicate unknown field error = %v, want ErrInvalidRotation", err)
	}
	unknown := strings.Replace(base, `{`, `{"extra":1,`, 1)
	if _, err := ParseRotationEvent(unknown); !errors.Is(err, ErrInvalidRotation) {
		t.Fatalf("unknown field error = %v, want ErrInvalidRotation", err)
	}
	// No row accepted by the verifier when a duplicate-key statement is stored.
	st := migratedStore(t)
	key1 := newTestKey(t, 1, "lineage-1")
	a := mustNewAppender(t, &staticSigner{key: key1.signingKey()})
	dup := replace(base, `"disposition":"retired"`, `"disposition":"revoked","disposition":"retired"`)
	mustAppend(t, a, st, Event{
		Timestamp: time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC), EventType: EventKeyRotation,
		Actor: "admin", ScopeOrg: "org-1", Purpose: KeyRowPurposeRotation, Details: dup,
	})
	v := mustNewVerifier(t, &mapResolver{keys: map[uint64]KeyMetadata{1: key1.metadata(KeyStatusActive)}})
	if _, err := v.Verify(context.Background(), st); !errors.Is(err, ErrInvalidRotation) {
		t.Fatalf("verifier duplicate-key row error = %v, want ErrInvalidRotation", err)
	}
}
