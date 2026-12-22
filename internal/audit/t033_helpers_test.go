// test helpers. Traceability: AC-SEC-02,
// PT-SEC-02, INV-07, INV-04/P5, AB-11, AB-28, ADR010-E1..E6.
package audit

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"
)

func t033FixedStatement(disp RotationDisposition) RotationStatement {
	pub := make([]byte, ed25519.PublicKeySize)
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
		NewPublicKey:     ed25519.PublicKey(pub),
		RootLineage:      "lineage-1",
		Reason:           "scheduled",
		Disposition:      disp,
	}
}

func t033FixedEvent(disp RotationDisposition) RotationEvent {
	return RotationEvent{
		Statement:    t033FixedStatement(disp),
		OldSignature: bytes.Repeat([]byte{0xaa}, ed25519.SignatureSize),
		NewSignature: bytes.Repeat([]byte{0xbb}, ed25519.SignatureSize),
	}
}

func t033Statement(oldV, newV uint64, lineage, reason string, pub ed25519.PublicKey, disp RotationDisposition) RotationStatement {
	return RotationStatement{
		StatementVersion: RotationStatementVersionValue,
		KeyPurpose:       KeyPurposeSigning,
		OldKeyVersion:    oldV,
		NewKeyVersion:    newV,
		OldAlgorithm:     AlgorithmEd25519,
		NewAlgorithm:     AlgorithmEd25519,
		NewPublicKey:     pub,
		RootLineage:      lineage,
		Reason:           reason,
		Disposition:      disp,
	}
}

func t033WireMap(t *testing.T, details string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(details), &m); err != nil {
		t.Fatalf("unmarshal details: %v", err)
	}
	return m
}

func t033MarshalMap(t *testing.T, m map[string]any) string {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal map: %v", err)
	}
	return string(b)
}

// t033LegacyV1Details builds the legacy v1 rotation statement wire
// (no statement_version/key_purpose/disposition).
func t033LegacyV1Details(t *testing.T) string {
	t.Helper()
	st := t033FixedStatement(RotationDispositionRetired)
	return fmt.Sprintf(`{"old_key_version":%d,"new_key_version":%d,"old_algorithm":%q,"new_algorithm":%q,"new_public_key":%q,"root_lineage":%q,"reason":%q,"old_signature":%q,"new_signature":%q,"dual_sig_reserved":null}`,
		st.OldKeyVersion, st.NewKeyVersion, st.OldAlgorithm, st.NewAlgorithm,
		base64.StdEncoding.EncodeToString(st.NewPublicKey), st.RootLineage, st.Reason,
		base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xaa}, 64)),
		base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xbb}, 64)))
}

// t033LegacyV1SigningMessage builds the legacy v1 domain-separated rotation
// message for domain-separation tests.
func t033LegacyV1SigningMessage(st RotationStatement) ([]byte, error) {
	buf := make([]byte, 0, 192)
	var err error
	if buf, err = appendLP(buf, []byte("1API-audit-rotation-v1")); err != nil {
		return nil, err
	}
	if buf, err = appendU64Field(buf, st.OldKeyVersion); err != nil {
		return nil, err
	}
	if buf, err = appendU64Field(buf, st.NewKeyVersion); err != nil {
		return nil, err
	}
	if buf, err = appendStringField(buf, st.OldAlgorithm); err != nil {
		return nil, err
	}
	if buf, err = appendStringField(buf, st.NewAlgorithm); err != nil {
		return nil, err
	}
	if buf, err = appendLP(buf, st.NewPublicKey); err != nil {
		return nil, err
	}
	if buf, err = appendStringField(buf, st.RootLineage); err != nil {
		return nil, err
	}
	if buf, err = appendStringField(buf, st.Reason); err != nil {
		return nil, err
	}
	return buf, nil
}

// keyPurposeOther is well-formed but not the purpose of a signing key.
const keyPurposeOther = "audit_export"
