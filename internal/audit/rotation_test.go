package audit

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
)

func testRotationStatement() RotationStatement {
	pub := make([]byte, 32)
	for i := range pub {
		pub[i] = byte(i + 1)
	}
	return RotationStatement{
		StatementVersion: RotationStatementVersionValue,
		KeyPurpose:       KeyPurposeSigning,
		OldKeyVersion:    1,
		NewKeyVersion:    2,
		OldAlgorithm:     AlgorithmEd25519,
		NewAlgorithm:     AlgorithmEd25519,
		NewPublicKey:     pub,
		RootLineage:      "lineage-1",
		Reason:           "scheduled",
		Disposition:      RotationDispositionRetired,
	}
}

func testRotationEvent() RotationEvent {
	return RotationEvent{
		Statement:    testRotationStatement(),
		OldSignature: bytes.Repeat([]byte{0xaa}, 64),
		NewSignature: bytes.Repeat([]byte{0xbb}, 64),
	}
}

func TestRotationSigningMessageVector(t *testing.T) {
	msg, err := RotationSigningMessage(testRotationStatement())
	if err != nil {
		t.Fatalf("RotationSigningMessage: %v", err)
	}
	want := "00000016314150492d61756469742d726f746174696f6e2d7632" +
		"000000080000000000000002" +
		"000000080000000000000001" +
		"000000080000000000000002" +
		"0000000745643235353139" +
		"0000000745643235353139" +
		"000000200102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20" +
		"000000096c696e656167652d31" +
		"000000097363686564756c6564" +
		"0000000d61756469745f7369676e696e67" +
		"0000000772657469726564"
	if got := hex.EncodeToString(msg); got != want {
		t.Fatalf("rotation signing message = %s, want %s", got, want)
	}
	if len(msg) != 174 {
		t.Errorf("rotation message length = %d, want 174", len(msg))
	}
}

func TestRotationEventEncodeParseRoundTrip(t *testing.T) {
	ev := testRotationEvent()
	details, err := EncodeRotationEvent(ev)
	if err != nil {
		t.Fatalf("EncodeRotationEvent: %v", err)
	}
	// Canonical JSON: deterministic field order and null reserved field.
	if strings.Count(details, `"dual_sig_reserved":null`) != 1 {
		t.Errorf("encoded rotation details missing null reserved field: %s", details)
	}
	if !strings.HasPrefix(details, `{"statement_version":2,"key_purpose":"audit_signing","old_key_version":1,"new_key_version":2,`) {
		t.Errorf("encoded rotation details field order/prefix unexpected: %s", details)
	}
	again, err := EncodeRotationEvent(ev)
	if err != nil {
		t.Fatalf("EncodeRotationEvent second call: %v", err)
	}
	if details != again {
		t.Errorf("EncodeRotationEvent not deterministic")
	}

	parsed, err := ParseRotationEvent(details)
	if err != nil {
		t.Fatalf("ParseRotationEvent: %v", err)
	}
	if parsed.Statement.StatementVersion != ev.Statement.StatementVersion ||
		parsed.Statement.KeyPurpose != ev.Statement.KeyPurpose ||
		parsed.Statement.OldKeyVersion != ev.Statement.OldKeyVersion ||
		parsed.Statement.NewKeyVersion != ev.Statement.NewKeyVersion ||
		parsed.Statement.OldAlgorithm != ev.Statement.OldAlgorithm ||
		parsed.Statement.NewAlgorithm != ev.Statement.NewAlgorithm ||
		parsed.Statement.RootLineage != ev.Statement.RootLineage ||
		parsed.Statement.Reason != ev.Statement.Reason ||
		parsed.Statement.Disposition != ev.Statement.Disposition ||
		!bytes.Equal(parsed.Statement.NewPublicKey, ev.Statement.NewPublicKey) {
		t.Errorf("parsed statement differs: %+v", parsed.Statement)
	}
	if !bytes.Equal(parsed.OldSignature, ev.OldSignature) || !bytes.Equal(parsed.NewSignature, ev.NewSignature) {
		t.Errorf("parsed signatures differ")
	}

	// dual_sig_reserved must be the JSON literal null; absent or
	// non-null forms (including an empty array) fail closed.
	raw := strings.Replace(details, `"dual_sig_reserved":null`, `"dual_sig_reserved":[]`, 1)
	if _, err := ParseRotationEvent(raw); !errors.Is(err, ErrInvalidRotation) {
		t.Errorf("ParseRotationEvent empty reserved array error = %v, want ErrInvalidRotation", err)
	}
	raw = strings.Replace(details, `,"dual_sig_reserved":null`, ``, 1)
	if _, err := ParseRotationEvent(raw); !errors.Is(err, ErrInvalidRotation) {
		t.Errorf("ParseRotationEvent absent reserved field error = %v, want ErrInvalidRotation", err)
	}
}

func TestRotationEventRejectsInvalidPayloads(t *testing.T) {
	details, err := EncodeRotationEvent(testRotationEvent())
	if err != nil {
		t.Fatalf("EncodeRotationEvent: %v", err)
	}

	var obj map[string]any
	if err := json.Unmarshal([]byte(details), &obj); err != nil {
		t.Fatalf("unmarshal test details: %v", err)
	}
	mutate := func(fn func(map[string]any)) string {
		cp := make(map[string]any, len(obj))
		for k, v := range obj {
			cp[k] = v
		}
		fn(cp)
		b, err := json.Marshal(cp)
		if err != nil {
			t.Fatalf("marshal mutated: %v", err)
		}
		return string(b)
	}

	cases := map[string]string{
		"malformed":          `{`,
		"unknown field":      mutate(func(m map[string]any) { m["extra"] = true }),
		"reserved populated": mutate(func(m map[string]any) { m["dual_sig_reserved"] = []any{map[string]any{"alg": "ML-DSA"}} }),
		"reserved object":    mutate(func(m map[string]any) { m["dual_sig_reserved"] = map[string]any{"x": 1} }),
		"old version zero":   mutate(func(m map[string]any) { m["old_key_version"] = 0 }),
		"new version same":   mutate(func(m map[string]any) { m["new_key_version"] = 1 }),
		"new version skip":   mutate(func(m map[string]any) { m["new_key_version"] = 3 }),
		"old alg unknown":    mutate(func(m map[string]any) { m["old_algorithm"] = "RSA" }),
		"new alg unknown":    mutate(func(m map[string]any) { m["new_algorithm"] = "ML-DSA-65" }),
		"short public key":   mutate(func(m map[string]any) { m["new_public_key"] = "AAAA" }),
		"empty lineage":      mutate(func(m map[string]any) { m["root_lineage"] = "" }),
		"short old sig":      mutate(func(m map[string]any) { m["old_signature"] = "AAAA" }),
		"short new sig":      mutate(func(m map[string]any) { m["new_signature"] = "AAAA" }),
		"trailing":           details + `{}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseRotationEvent(raw)
			if err == nil {
				t.Fatalf("ParseRotationEvent accepted invalid payload (%s)", name)
			}
			if !errors.Is(err, ErrInvalidRotation) {
				t.Errorf("error = %v, want ErrInvalidRotation", err)
			}
		})
	}
}

func TestRotationRejectsVersionOverflowAndZero(t *testing.T) {
	cases := map[string]RotationStatement{
		"old zero": func() RotationStatement {
			s := testRotationStatement()
			s.OldKeyVersion = 0
			s.NewKeyVersion = 1
			return s
		}(),
		"overflow wrap to zero": func() RotationStatement {
			s := testRotationStatement()
			s.OldKeyVersion = math.MaxUint64
			s.NewKeyVersion = 0
			return s
		}(),
		"overflow wrap to max": func() RotationStatement {
			s := testRotationStatement()
			s.OldKeyVersion = math.MaxUint64
			s.NewKeyVersion = math.MaxUint64
			return s
		}(),
	}
	for name, stmt := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := RotationSigningMessage(stmt); !errors.Is(err, ErrInvalidRotation) {
				t.Errorf("RotationSigningMessage error = %v, want ErrInvalidRotation", err)
			}
			ev := RotationEvent{Statement: stmt, OldSignature: bytes.Repeat([]byte{0xaa}, 64), NewSignature: bytes.Repeat([]byte{0xbb}, 64)}
			if _, err := EncodeRotationEvent(ev); !errors.Is(err, ErrInvalidRotation) {
				t.Errorf("EncodeRotationEvent error = %v, want ErrInvalidRotation", err)
			}
		})
	}

	valid, err := EncodeRotationEvent(testRotationEvent())
	if err != nil {
		t.Fatalf("EncodeRotationEvent: %v", err)
	}
	rawOverflow := strings.Replace(valid,
		`"old_key_version":1,"new_key_version":2`,
		`"old_key_version":18446744073709551615,"new_key_version":0`, 1)
	if rawOverflow == valid {
		t.Fatal("test setup failed to substitute overflow versions")
	}
	if _, err := ParseRotationEvent(rawOverflow); !errors.Is(err, ErrInvalidRotation) {
		t.Errorf("ParseRotationEvent overflow error = %v, want ErrInvalidRotation", err)
	}
}

func TestEncodeRotationEventRejectsInvalidEvent(t *testing.T) {
	cases := map[string]func(*RotationEvent){
		"zero old": func(e *RotationEvent) { e.Statement.OldKeyVersion = 0 },
		"skip new": func(e *RotationEvent) { e.Statement.NewKeyVersion = 4 },
		"bad alg":  func(e *RotationEvent) { e.Statement.NewAlgorithm = "RSA" },
		"short pub": func(e *RotationEvent) {
			e.Statement.NewPublicKey = []byte{1, 2, 3}
		},
		"empty lineage": func(e *RotationEvent) { e.Statement.RootLineage = "" },
		"short old sig": func(e *RotationEvent) { e.OldSignature = []byte{1} },
		"short new sig": func(e *RotationEvent) { e.NewSignature = []byte{1} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			ev := testRotationEvent()
			mutate(&ev)
			if _, err := EncodeRotationEvent(ev); err == nil {
				t.Fatalf("EncodeRotationEvent accepted invalid event (%s)", name)
			} else if !errors.Is(err, ErrInvalidRotation) {
				t.Fatalf("error = %v, want ErrInvalidRotation", err)
			}
		})
	}
}
