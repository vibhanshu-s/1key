package audit

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"unicode/utf8"
)

const maxRotationDetailsBytes = 16 * 1024

// RotationDisposition is the signed retired-vs-revoked disposition carried by
// a v2 rotation/revocation statement.
type RotationDisposition string

const (
	RotationDispositionRetired RotationDisposition = "retired"
	RotationDispositionRevoked RotationDisposition = "revoked"
)

// Canonical key-lifecycle audit-row purposes. The row
// purpose must be the exact canonical partner of the signed disposition:
// audit-key-rotation <-> retired, audit-key-revocation <-> revoked.
const (
	KeyRowPurposeRotation   = "audit-key-rotation"
	KeyRowPurposeRevocation = "audit-key-revocation"
)

// RotationStatement is the canonical v2 audit signing-key rotation statement
// signed by BOTH the old and new key versions (replaces the
// legacy v1 shape, which is rejected fail closed). The old key authorizes the
// transition and the new key proves possession; both signatures authenticate
// StatementVersion, KeyPurpose and Disposition via RotationSigningMessage.
type RotationStatement struct {
	StatementVersion int
	KeyPurpose       string
	OldKeyVersion    uint64
	NewKeyVersion    uint64
	OldAlgorithm     string
	NewAlgorithm     string
	NewPublicKey     ed25519.PublicKey
	RootLineage      string
	Reason           string
	Disposition      RotationDisposition
}

// RotationEvent is a parsed audit_key_rotation event payload: the v2 rotation
// statement plus the mandatory old-key authorizing signature and new-key
// possession signature over RotationSigningMessage.
type RotationEvent struct {
	Statement    RotationStatement
	OldSignature []byte
	NewSignature []byte
}

type rotationDetailsWire struct {
	StatementVersion int             `json:"statement_version"`
	KeyPurpose       string          `json:"key_purpose"`
	OldKeyVersion    uint64          `json:"old_key_version"`
	NewKeyVersion    uint64          `json:"new_key_version"`
	OldAlgorithm     string          `json:"old_algorithm"`
	NewAlgorithm     string          `json:"new_algorithm"`
	NewPublicKey     []byte          `json:"new_public_key"`
	RootLineage      string          `json:"root_lineage"`
	Reason           string          `json:"reason"`
	Disposition      string          `json:"disposition"`
	OldSignature     []byte          `json:"old_signature"`
	NewSignature     []byte          `json:"new_signature"`
	DualSigReserved  json.RawMessage `json:"dual_sig_reserved"`
}

// validateKeyPurpose enforces the closed canonical key-purpose allowlist for
// signing-key metadata/statements: exact, case-sensitive `audit_signing` only.
// Empty, mixed-case, whitespace-padded, non-UTF-8, audit_export and any
// custom/unknown value fail closed (never defaulted, never treated as retired).
func validateKeyPurpose(purpose string) error {
	if purpose != KeyPurposeSigning {
		return fmt.Errorf("%w: key purpose is not canonical", ErrUnknownKeyPurpose)
	}
	return nil
}

// validateRotationDisposition enforces the closed disposition enum for signed
// rotation/revocation statements: retired or revoked only (active is never a
// valid statement disposition).
func validateRotationDisposition(disp RotationDisposition) error {
	switch disp {
	case RotationDispositionRetired, RotationDispositionRevoked:
		return nil
	default:
		return fmt.Errorf("%w: disposition must be retired or revoked", ErrInvalidRotationDisposition)
	}
}

// keyStatusFromDisposition maps a validated signed disposition to the derived
// key lifecycle status.
func keyStatusFromDisposition(disp RotationDisposition) (KeyStatus, error) {
	switch disp {
	case RotationDispositionRetired:
		return KeyStatusRetired, nil
	case RotationDispositionRevoked:
		return KeyStatusRevoked, nil
	default:
		return "", fmt.Errorf("%w: disposition must be retired or revoked", ErrInvalidRotationDisposition)
	}
}

// validateKeyLifecycleRowPurpose enforces the exact canonical row
// purpose/disposition pair for key-lifecycle rotation rows. The row purpose is
// validated but is never the source of a disposition; custom/unknown purposes
// are hard fail-closed errors.
func validateKeyLifecycleRowPurpose(purpose string, disp RotationDisposition) error {
	if err := validateRotationDisposition(disp); err != nil {
		return err
	}
	expected := KeyRowPurposeRotation
	if disp == RotationDispositionRevoked {
		expected = KeyRowPurposeRevocation
	}
	if purpose != KeyRowPurposeRotation && purpose != KeyRowPurposeRevocation {
		return fmt.Errorf("%w: key-lifecycle row purpose is not canonical", ErrUnknownKeyPurpose)
	}
	if purpose != expected {
		return fmt.Errorf("%w: key-lifecycle row purpose does not match signed disposition", ErrInvalidRotationDisposition)
	}
	return nil
}

func validateRotationStatement(stmt RotationStatement) error {
	if stmt.StatementVersion != RotationStatementVersionValue {
		return fmt.Errorf("%w: statement_version must be %d", ErrUnsupportedRotationStatementVersion, RotationStatementVersionValue)
	}
	if err := validateKeyPurpose(stmt.KeyPurpose); err != nil {
		return err
	}
	if err := validateRotationDisposition(stmt.Disposition); err != nil {
		return err
	}
	if stmt.OldKeyVersion == 0 {
		return fmt.Errorf("%w: old key version must be >= 1", ErrInvalidRotation)
	}
	if stmt.OldKeyVersion == math.MaxUint64 || stmt.NewKeyVersion == 0 {
		return fmt.Errorf("%w: key version overflow or zero", ErrInvalidRotation)
	}
	if stmt.NewKeyVersion != stmt.OldKeyVersion+1 {
		return fmt.Errorf("%w: new key version must be the next monotonic version", ErrInvalidRotation)
	}
	if stmt.OldAlgorithm != AlgorithmEd25519 || stmt.NewAlgorithm != AlgorithmEd25519 {
		return fmt.Errorf("%w: rotation algorithm is not supported", ErrInvalidRotation)
	}
	if len(stmt.NewPublicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: new public key length is invalid", ErrInvalidRotation)
	}
	if stmt.RootLineage == "" || !utf8.ValidString(stmt.RootLineage) {
		return fmt.Errorf("%w: root lineage is required", ErrInvalidRotation)
	}
	if !utf8.ValidString(stmt.Reason) {
		return fmt.Errorf("%w: reason is not valid UTF-8", ErrInvalidRotation)
	}
	return nil
}

// RotationSigningMessage returns the canonical domain-separated v2 rotation
// statement message signed by both the old and new key versions:
//
//	lp("1API-audit-rotation-v2") || lp(u64(2)) ||
//	lp(u64(old_key_version)) || lp(u64(new_key_version)) ||
//	lp(old_algorithm) || lp(new_algorithm) || lp(new_public_key) ||
//	lp(root_lineage) || lp(reason) || lp(key_purpose) || lp(disposition)
func RotationSigningMessage(stmt RotationStatement) ([]byte, error) {
	if err := validateRotationStatement(stmt); err != nil {
		return nil, err
	}
	buf := make([]byte, 0, 224)
	var err error
	if buf, err = appendLP(buf, []byte(RotationDomainLabel)); err != nil {
		return nil, err
	}
	if buf, err = appendU64Field(buf, uint64(RotationStatementVersionValue)); err != nil {
		return nil, err
	}
	if buf, err = appendU64Field(buf, stmt.OldKeyVersion); err != nil {
		return nil, err
	}
	if buf, err = appendU64Field(buf, stmt.NewKeyVersion); err != nil {
		return nil, err
	}
	if buf, err = appendStringField(buf, stmt.OldAlgorithm); err != nil {
		return nil, err
	}
	if buf, err = appendStringField(buf, stmt.NewAlgorithm); err != nil {
		return nil, err
	}
	if buf, err = appendLP(buf, stmt.NewPublicKey); err != nil {
		return nil, err
	}
	if buf, err = appendStringField(buf, stmt.RootLineage); err != nil {
		return nil, err
	}
	if buf, err = appendStringField(buf, stmt.Reason); err != nil {
		return nil, err
	}
	if buf, err = appendStringField(buf, stmt.KeyPurpose); err != nil {
		return nil, err
	}
	if buf, err = appendStringField(buf, string(stmt.Disposition)); err != nil {
		return nil, err
	}
	return buf, nil
}

// scanStrictJSONValue performs an explicit token-level duplicate-key scan of a
// single JSON value. Go encoding/json accepts duplicate object keys with
// last-wins semantics; Rotation details must reject them fail closed. It also
// records the top-level object's keys and whether the top-level value is an
// object.
func scanStrictJSONValue(dec *json.Decoder, topKeys map[string]bool, depth int, topObject *bool) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		if depth == 0 {
			*topObject = false
		}
		return nil
	}
	switch delim {
	case '{':
		if depth == 0 {
			*topObject = true
		}
		keys := make(map[string]bool)
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return errors.New("object key is not a string")
			}
			if keys[key] {
				return fmt.Errorf("duplicate JSON object key")
			}
			keys[key] = true
			if depth == 0 {
				topKeys[key] = true
			}
			if err := scanStrictJSONValue(dec, topKeys, depth+1, topObject); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return errors.New("malformed JSON object")
		}
		return nil
	case '[':
		if depth == 0 {
			*topObject = false
		}
		for dec.More() {
			if err := scanStrictJSONValue(dec, topKeys, depth+1, topObject); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return errors.New("malformed JSON array")
		}
		return nil
	default:
		return errors.New("unexpected JSON delimiter")
	}
}

func scanStrictJSON(data []byte) (map[string]bool, bool, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	topKeys := make(map[string]bool)
	topObject := false
	if err := scanStrictJSONValue(dec, topKeys, 0, &topObject); err != nil {
		return nil, false, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, false, errors.New("trailing data")
	}
	return topKeys, topObject, nil
}

var canonicalRotationFields = map[string]bool{
	"statement_version": true,
	"key_purpose":       true,
	"old_key_version":   true,
	"new_key_version":   true,
	"old_algorithm":     true,
	"new_algorithm":     true,
	"new_public_key":    true,
	"root_lineage":      true,
	"reason":            true,
	"disposition":       true,
	"old_signature":     true,
	"new_signature":     true,
	"dual_sig_reserved": true,
}

func validateCanonicalRotationKeys(topKeys map[string]bool) error {
	for key := range topKeys {
		if !canonicalRotationFields[key] {
			return fmt.Errorf("%w: unknown rotation details field", ErrInvalidRotation)
		}
	}
	return nil
}

// ParseRotationEvent strictly parses canonical v2 rotation event details.
// Legacy v1 statements, unsupported statement versions, unknown fields,
// trailing data, duplicate JSON object keys (never last-wins), populated
// reserved fields, non-canonical purposes/dispositions and invalid
// signature/public-key lengths are rejected fail closed with typed errors.
func ParseRotationEvent(details string) (RotationEvent, error) {
	if len(details) == 0 || len(details) > maxRotationDetailsBytes {
		return RotationEvent{}, fmt.Errorf("%w: rotation details size is invalid", ErrInvalidRotation)
	}
	data := []byte(details)
	topKeys, topObject, err := scanStrictJSON(data)
	if err != nil {
		return RotationEvent{}, fmt.Errorf("%w: malformed or duplicate-key rotation details", ErrInvalidRotation)
	}
	if !topObject {
		return RotationEvent{}, fmt.Errorf("%w: rotation details must be a JSON object", ErrInvalidRotation)
	}
	// Exact case-sensitive canonical field allowlist: unknown fields and
	// case-variant keys (for example "Disposition") are rejected fail closed so
	// Go encoding/json case-insensitive field matching can never accept or
	// last-wins a non-canonical key.
	if err := validateCanonicalRotationKeys(topKeys); err != nil {
		return RotationEvent{}, err
	}
	if !topKeys["statement_version"] {
		if !topKeys["key_purpose"] && !topKeys["disposition"] {
			return RotationEvent{}, fmt.Errorf("%w: legacy v1 rotation statement", ErrLegacyRotationStatementUnsupported)
		}
		return RotationEvent{}, fmt.Errorf("%w: statement_version is missing", ErrUnsupportedRotationStatementVersion)
	}
	if !topKeys["dual_sig_reserved"] {
		return RotationEvent{}, fmt.Errorf("%w: dual_sig_reserved is required", ErrInvalidRotation)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var wire rotationDetailsWire
	if err := dec.Decode(&wire); err != nil {
		return RotationEvent{}, fmt.Errorf("%w: malformed rotation details", ErrInvalidRotation)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return RotationEvent{}, fmt.Errorf("%w: trailing data in rotation details", ErrInvalidRotation)
	}
	if wire.StatementVersion != RotationStatementVersionValue {
		return RotationEvent{}, fmt.Errorf("%w: found statement_version %d", ErrUnsupportedRotationStatementVersion, wire.StatementVersion)
	}
	if err := validateKeyPurpose(wire.KeyPurpose); err != nil {
		return RotationEvent{}, err
	}
	disp := RotationDisposition(wire.Disposition)
	if err := validateRotationDisposition(disp); err != nil {
		return RotationEvent{}, err
	}
	// dual_sig_reserved must be the literal null.
	trimmedReserved := bytes.TrimSpace(wire.DualSigReserved)
	if len(trimmedReserved) == 0 || !bytes.Equal(trimmedReserved, []byte("null")) {
		return RotationEvent{}, fmt.Errorf("%w: dual_sig_reserved must be null", ErrInvalidRotation)
	}
	stmt := RotationStatement{
		StatementVersion: wire.StatementVersion,
		KeyPurpose:       wire.KeyPurpose,
		OldKeyVersion:    wire.OldKeyVersion,
		NewKeyVersion:    wire.NewKeyVersion,
		OldAlgorithm:     wire.OldAlgorithm,
		NewAlgorithm:     wire.NewAlgorithm,
		NewPublicKey:     append(ed25519.PublicKey(nil), wire.NewPublicKey...),
		RootLineage:      wire.RootLineage,
		Reason:           wire.Reason,
		Disposition:      disp,
	}
	if err := validateRotationStatement(stmt); err != nil {
		return RotationEvent{}, err
	}
	if len(wire.OldSignature) != ed25519.SignatureSize || len(wire.NewSignature) != ed25519.SignatureSize {
		return RotationEvent{}, fmt.Errorf("%w: rotation cross-signature length is invalid", ErrInvalidRotation)
	}
	return RotationEvent{
		Statement:    stmt,
		OldSignature: append([]byte(nil), wire.OldSignature...),
		NewSignature: append([]byte(nil), wire.NewSignature...),
	}, nil
}
