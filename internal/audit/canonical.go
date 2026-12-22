package audit

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"time"
	"unicode/utf8"
)

// Labels that keep hashes and signatures of different kinds apart. They are
// part of the file format: never change or reuse them.
const (
	RowDomainLabel                = "1API-audit-row-v1"
	SigDomainLabel                = "1API-audit-sig-v1"
	GenesisLabel                  = "1API-audit-genesis-v1"
	RotationDomainLabel           = "1API-audit-rotation-v2"
	RotationStatementVersionValue = 2
	AlgorithmEd25519              = "Ed25519"
	SchemaVersion                 = 1

	// EventKeyRotation carries a signed key rotation. 1Key never writes one;
	// one that is in a log is checked in full.
	EventKeyRotation = "audit_key_rotation"
	// EventRootLineageRecovery is never written by 1Key. A log that contains
	// one is refused.
	EventRootLineageRecovery = "audit_root_lineage_recovery"
)

// GenesisHash is the domain-separated fixed prev_hash value for seq=1:
// SHA-256("1API-audit-genesis-v1").
var GenesisHash = sha256.Sum256([]byte(GenesisLabel))

const maxFieldLen = 1<<32 - 1

// appendLP appends a length-prefixed field: 4-byte big-endian length followed
// by the bytes. This canonical encoding is unambiguous for all field values.
// It fails closed if a field cannot be represented by the 4-byte length.
func appendLP(dst []byte, b []byte) ([]byte, error) {
	if uint64(len(b)) > maxFieldLen {
		return nil, fmt.Errorf("%w: field too long", ErrInvalidEvent)
	}
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(b)))
	dst = append(dst, lenBuf[:]...)
	dst = append(dst, b...)
	return dst, nil
}

// appendU64Field appends an unsigned 64-bit integer as a length-prefixed field
// (8-byte big-endian payload).
func appendU64Field(dst []byte, n uint64) ([]byte, error) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], n)
	return appendLP(dst, buf[:])
}

func appendStringField(dst []byte, s string) ([]byte, error) {
	return appendLP(dst, []byte(s))
}

func validateCanonicalTimestamp(ts string) error {
	if ts == "" {
		return fmt.Errorf("%w: timestamp is required", ErrInvalidEvent)
	}
	parsed, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return fmt.Errorf("%w: timestamp is not RFC3339Nano", ErrInvalidEvent)
	}
	if parsed.UTC().Format(time.RFC3339Nano) != ts {
		return fmt.Errorf("%w: timestamp is not canonical UTC RFC3339Nano", ErrInvalidEvent)
	}
	return nil
}

func validateUTF8Field(name, value string) error {
	if !utf8.ValidString(value) {
		return fmt.Errorf("%w: %s is not valid UTF-8", ErrInvalidEvent, name)
	}
	return nil
}

// validateRowFields checks the canonical encoding preconditions of a row.
// Error messages include field names only, never field values.
func validateRowFields(r Row) error {
	if r.Seq == 0 {
		return fmt.Errorf("%w: seq must be >= 1", ErrInvalidEvent)
	}
	if err := validateCanonicalTimestamp(r.Timestamp); err != nil {
		return err
	}
	if r.EventType == "" {
		return fmt.Errorf("%w: event type is required", ErrInvalidEvent)
	}
	for _, f := range []struct {
		name  string
		value string
	}{
		{"event_type", r.EventType},
		{"actor", r.Actor},
		{"scope_org", r.ScopeOrg},
		{"purpose", r.Purpose},
		{"details", r.Details},
	} {
		if err := validateUTF8Field(f.name, f.value); err != nil {
			return err
		}
	}
	return nil
}

// RowHashMessage returns the canonical, domain-separated byte string that is
// SHA-256-hashed to compute a row's row_hash:
//
//	lp("1API-audit-row-v1") ||
//	lp(u64(seq)) || lp(timestamp) || lp(event_type) || lp(actor) ||
//	lp(scope_org) || lp(purpose) || lp(details) || lp(prev_hash)
//
// Every field (including integers and fixed-size hashes) is length-prefixed
// with a 4-byte big-endian length.
func RowHashMessage(r Row) ([]byte, error) {
	if err := validateRowFields(r); err != nil {
		return nil, err
	}
	buf := make([]byte, 0, 256)
	var err error
	if buf, err = appendLP(buf, []byte(RowDomainLabel)); err != nil {
		return nil, err
	}
	if buf, err = appendU64Field(buf, r.Seq); err != nil {
		return nil, err
	}
	for _, s := range []string{r.Timestamp, r.EventType, r.Actor, r.ScopeOrg, r.Purpose, r.Details} {
		if buf, err = appendStringField(buf, s); err != nil {
			return nil, err
		}
	}
	if buf, err = appendLP(buf, r.PrevHash[:]); err != nil {
		return nil, err
	}
	return buf, nil
}

// ComputeRowHash recomputes the row hash using the canonical encoding.
func ComputeRowHash(r Row) ([32]byte, error) {
	msg, err := RowHashMessage(r)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(msg), nil
}

// RowSigningMessage returns the canonical, domain-separated message signed by
// the active signing key for a row:
//
//	lp("1API-audit-sig-v1") || lp(u64(seq)) || lp(row_hash) ||
//	lp(u64(key_version)) || lp(sig_alg)
//
// It binds sequence, row hash, key version and algorithm to prevent
// cross-protocol signature reuse.
func RowSigningMessage(r Row) ([]byte, error) {
	if err := validateRowFields(r); err != nil {
		return nil, err
	}
	if r.SigAlg != AlgorithmEd25519 {
		return nil, fmt.Errorf("%w: row signature algorithm is not supported", ErrUnsupportedAlgorithm)
	}
	if r.KeyVersion == 0 {
		return nil, fmt.Errorf("%w: key_version must be >= 1", ErrKeyMetadata)
	}
	buf := make([]byte, 0, 160)
	var err error
	if buf, err = appendLP(buf, []byte(SigDomainLabel)); err != nil {
		return nil, err
	}
	if buf, err = appendU64Field(buf, r.Seq); err != nil {
		return nil, err
	}
	if buf, err = appendLP(buf, r.RowHash[:]); err != nil {
		return nil, err
	}
	if buf, err = appendU64Field(buf, r.KeyVersion); err != nil {
		return nil, err
	}
	if buf, err = appendStringField(buf, r.SigAlg); err != nil {
		return nil, err
	}
	return buf, nil
}
