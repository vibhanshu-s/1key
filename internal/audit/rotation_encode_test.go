package audit

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
)

// 1Key never rotates its log key. The tests write rotation events to prove
// that a log containing one is checked strictly.

// EncodeRotationEvent validates and encodes rotation event details as
// deterministic canonical v2 JSON suitable for Row.Details. The reserved
// dual-signature field is emitted as null in the MVP.
func EncodeRotationEvent(ev RotationEvent) (string, error) {
	if err := validateRotationStatement(ev.Statement); err != nil {
		return "", err
	}
	if len(ev.OldSignature) != ed25519.SignatureSize || len(ev.NewSignature) != ed25519.SignatureSize {
		return "", fmt.Errorf("%w: rotation cross-signature length is invalid", ErrInvalidRotation)
	}
	wire := rotationDetailsWire{
		StatementVersion: ev.Statement.StatementVersion,
		KeyPurpose:       ev.Statement.KeyPurpose,
		OldKeyVersion:    ev.Statement.OldKeyVersion,
		NewKeyVersion:    ev.Statement.NewKeyVersion,
		OldAlgorithm:     ev.Statement.OldAlgorithm,
		NewAlgorithm:     ev.Statement.NewAlgorithm,
		NewPublicKey:     append([]byte(nil), ev.Statement.NewPublicKey...),
		RootLineage:      ev.Statement.RootLineage,
		Reason:           ev.Statement.Reason,
		Disposition:      string(ev.Statement.Disposition),
		OldSignature:     append([]byte(nil), ev.OldSignature...),
		NewSignature:     append([]byte(nil), ev.NewSignature...),
		DualSigReserved:  json.RawMessage("null"),
	}
	b, err := json.Marshal(wire)
	if err != nil {
		return "", fmt.Errorf("%w: encode rotation details", ErrInvalidRotation)
	}
	if len(b) > maxRotationDetailsBytes {
		return "", fmt.Errorf("%w: rotation details too large", ErrInvalidRotation)
	}
	return string(b), nil
}
