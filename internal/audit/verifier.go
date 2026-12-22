package audit

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"

	"1api.local/core/internal/store"
)

// VerifyReport sums up a check of the whole log. RevokedKeySignatures lists
// rows signed by a key that was revoked; they are valid but not fresh.
//
// Rows cut off at the end cannot be noticed here (SECURITY.md).
type VerifyReport struct {
	Rows                 int
	HeadSeq              uint64
	HeadHash             [32]byte
	RevokedKeySignatures []uint64
}

// Verifier verifies the retained audit hash chain and per-row Ed25519
// signatures (including rotation records) against a supplied KeyResolver.
// Every non-nil error is fail closed.
type Verifier struct {
	keys KeyResolver
}

// NewVerifier validates and creates a verifier. A nil resolver fails closed.
func NewVerifier(keys KeyResolver) (*Verifier, error) {
	if keys == nil {
		return nil, fmt.Errorf("%w: key resolver is required", ErrInvalidInput)
	}
	return &Verifier{keys: keys}, nil
}

// Verify verifies every retained row in the audit_log table after enforcing
// the audit schema version (audit_schema_meta.version == SchemaVersion inside
// the same transaction). It is read-only with respect to audit rows (it never
// modifies rows, anchors or baselines) and returns a typed fail-closed error
// on any violation or unavailable key metadata. Empty logs verify as zero rows
// at this layer.
//
// KeyResolver calls happen while Verify holds the store transaction on the
// single-writer connection (internal/store uses MaxOpenConns(1)); see the
// KeyResolver deadlock warning. Verify passes ctx to ResolveKey, so resolver
// implementations must honor cancellation and return promptly.
func (v *Verifier) Verify(ctx context.Context, st *store.Store) (VerifyReport, error) {
	if v == nil || v.keys == nil {
		return VerifyReport{}, fmt.Errorf("%w: verifier is not initialized", ErrInvalidInput)
	}
	if st == nil {
		return VerifyReport{}, fmt.Errorf("%w: store is required", ErrInvalidInput)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var report VerifyReport
	var verifyErr error
	err := st.WriteTx(ctx, func(tx *sql.Tx) error {
		r, e := v.verifyTx(ctx, tx)
		report = r
		if e != nil {
			verifyErr = e
			return e
		}
		return nil
	})
	if verifyErr != nil {
		return report, verifyErr
	}
	if err != nil {
		return report, err
	}
	return report, nil
}

func verifySchemaVersion(ctx context.Context, tx *sql.Tx) error {
	var version int
	err := tx.QueryRowContext(ctx, `SELECT version FROM audit_schema_meta WHERE id = 1`).Scan(&version)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: schema metadata missing", ErrSchemaUnsupported)
	}
	if err != nil {
		// Includes an unmigrated store (missing table) or an unreadable
		// metadata table: fail closed with the typed sentinel, sanitized.
		return fmt.Errorf("%w: schema metadata unavailable", ErrSchemaUnsupported)
	}
	if version != SchemaVersion {
		return fmt.Errorf("%w: found schema version %d", ErrSchemaUnsupported, version)
	}
	return nil
}

func readAuditRowsTx(ctx context.Context, tx *sql.Tx) ([]Row, error) {
	q, err := tx.QueryContext(ctx,
		`SELECT seq, timestamp, event_type, actor, scope_org, purpose, details, prev_hash, row_hash, sig_alg, key_version, signature
		 FROM audit_log ORDER BY seq ASC`)
	if err != nil {
		return nil, err
	}
	var rows []Row
	for q.Next() {
		var r Row
		var seq, keyVersion int64
		var prevHash, rowHash, sig []byte
		if err := q.Scan(&seq, &r.Timestamp, &r.EventType, &r.Actor, &r.ScopeOrg, &r.Purpose, &r.Details,
			&prevHash, &rowHash, &r.SigAlg, &keyVersion, &sig); err != nil {
			_ = q.Close()
			return nil, err
		}
		if seq < 1 || keyVersion < 1 || len(prevHash) != 32 || len(rowHash) != 32 {
			_ = q.Close()
			return nil, fmt.Errorf("%w: malformed retained row", ErrTampered)
		}
		r.Seq = uint64(seq)
		r.KeyVersion = uint64(keyVersion)
		copy(r.PrevHash[:], prevHash)
		copy(r.RowHash[:], rowHash)
		r.Signature = append([]byte(nil), sig...)
		rows = append(rows, r)
	}
	if err := q.Err(); err != nil {
		_ = q.Close()
		return nil, err
	}
	if err := q.Close(); err != nil {
		return nil, err
	}
	return rows, nil
}

func (v *Verifier) verifyTx(ctx context.Context, tx *sql.Tx) (VerifyReport, error) {
	if err := verifySchemaVersion(ctx, tx); err != nil {
		return VerifyReport{}, err
	}
	rows, err := readAuditRowsTx(ctx, tx)
	if err != nil {
		return VerifyReport{}, err
	}
	return verifyChainRows(ctx, rows, v.keys)
}

func verifyChainRows(ctx context.Context, rows []Row, keys KeyResolver) (VerifyReport, error) {
	var report VerifyReport
	expectedSeq := uint64(1)
	expectedPrev := GenesisHash
	activeKeyVersion := uint64(1)
	type rowKeyRef struct {
		seq        uint64
		keyVersion uint64
	}
	rowRefs := make([]rowKeyRef, 0, len(rows))
	resolverStatus := make(map[uint64]KeyStatus)
	signedStatus := make(map[uint64]KeyStatus)

	noteResolverStatus := func(ver uint64, status KeyStatus) {
		if status == KeyStatusActive || status == KeyStatusRetired || status == KeyStatusRevoked {
			resolverStatus[ver] = status
		}
	}

	for _, r := range rows {
		if r.Seq != expectedSeq {
			return report, fmt.Errorf("%w: sequence gap/duplicate/reorder at expected seq %d", ErrTampered, expectedSeq)
		}
		if subtle.ConstantTimeCompare(r.PrevHash[:], expectedPrev[:]) != 1 {
			return report, fmt.Errorf("%w: prev_hash mismatch at seq %d", ErrTampered, r.Seq)
		}
		if err := validateRowFields(r); err != nil {
			return report, fmt.Errorf("%w: non-canonical row fields at seq %d", ErrTampered, r.Seq)
		}
		if r.SigAlg != AlgorithmEd25519 {
			return report, fmt.Errorf("%w: signature algorithm not supported at seq %d", ErrUnsupportedAlgorithm, r.Seq)
		}
		if r.KeyVersion == 0 || len(r.Signature) != ed25519.SignatureSize {
			return report, fmt.Errorf("%w: signature metadata invalid at seq %d", ErrTampered, r.Seq)
		}
		recomputed, err := ComputeRowHash(r)
		if err != nil {
			return report, fmt.Errorf("%w: row encoding invalid at seq %d", ErrTampered, r.Seq)
		}
		if subtle.ConstantTimeCompare(recomputed[:], r.RowHash[:]) != 1 {
			return report, fmt.Errorf("%w: row_hash mismatch at seq %d", ErrTampered, r.Seq)
		}

		if r.KeyVersion != activeKeyVersion {
			return report, fmt.Errorf("%w: key version %d not active at seq %d (active %d)", ErrKeyNotActive, r.KeyVersion, r.Seq, activeKeyVersion)
		}
		md, err := keys.ResolveKey(ctx, r.KeyVersion)
		if err != nil {
			// Sanitized: never include resolver/provider error text.
			return report, fmt.Errorf("%w", ErrKeyUnavailable)
		}
		if err := validateKeyMetadata(md, r.KeyVersion); err != nil {
			return report, err
		}
		noteResolverStatus(md.KeyVersion, md.Status)
		rowRefs = append(rowRefs, rowKeyRef{seq: r.Seq, keyVersion: r.KeyVersion})

		msg, err := RowSigningMessage(r)
		if err != nil {
			return report, fmt.Errorf("%w: signing message encoding invalid at seq %d", ErrTampered, r.Seq)
		}
		if !ed25519.Verify(md.PublicKey, msg, r.Signature) {
			return report, fmt.Errorf("%w: signature verification failed at seq %d", ErrTampered, r.Seq)
		}

		switch r.EventType {
		case EventKeyRotation:
			nextVersion, rotEv, err := verifyRotationDetailed(ctx, keys, r, activeKeyVersion, md)
			if err != nil {
				return report, err
			}
			oldStatus, serr := keyStatusFromDisposition(rotEv.Statement.Disposition)
			if serr != nil {
				return report, serr
			}
			signedStatus[rotEv.Statement.OldKeyVersion] = oldStatus
			signedStatus[rotEv.Statement.NewKeyVersion] = KeyStatusActive
			activeKeyVersion = nextVersion
		case EventRootLineageRecovery:
			// 1Key never replaces the root of an existing log, so such a row can
			// only come from somewhere else. Fail closed.
			return report, fmt.Errorf("%w at seq %d", ErrLineageRecoveryUnsupported, r.Seq)
		}

		expectedPrev = r.RowHash
		expectedSeq++
		report.Rows++
		report.HeadSeq = r.Seq
		report.HeadHash = r.RowHash
	}

	var revoked []uint64
	for _, ref := range rowRefs {
		status, ok := signedStatus[ref.keyVersion]
		if !ok {
			status = resolverStatus[ref.keyVersion]
		}
		if status == KeyStatusRevoked {
			revoked = append(revoked, ref.seq)
		}
	}
	report.RevokedKeySignatures = revoked
	if len(revoked) > 0 {
		return report, fmt.Errorf("%w: %d row(s) signed by revoked key version", ErrRevokedKeySignature, len(revoked))
	}
	return report, nil
}

func validateKeyMetadata(md KeyMetadata, expectedVersion uint64) error {
	if md.KeyVersion == 0 || md.KeyVersion != expectedVersion {
		return fmt.Errorf("%w: key version mismatch", ErrKeyMetadata)
	}
	if md.Algorithm != AlgorithmEd25519 {
		return fmt.Errorf("%w: key algorithm mismatch or unsupported", ErrKeyMetadata)
	}
	if len(md.PublicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: public key length is invalid", ErrKeyMetadata)
	}
	if md.RootLineage == "" {
		return fmt.Errorf("%w: root lineage is required", ErrKeyMetadata)
	}
	switch md.Status {
	case KeyStatusActive, KeyStatusRetired, KeyStatusRevoked:
	default:
		return fmt.Errorf("%w: key status is invalid", ErrKeyMetadata)
	}
	return nil
}

func verifyRotationDetailed(ctx context.Context, keys KeyResolver, r Row, activeKeyVersion uint64, rowMD KeyMetadata) (uint64, RotationEvent, error) {
	rot, err := ParseRotationEvent(r.Details)
	if err != nil {
		return 0, RotationEvent{}, err
	}
	stmt := rot.Statement
	// The row purpose must be the exact canonical partner of the signed
	// disposition; it is validated but is never the source of a disposition.
	if err := validateKeyLifecycleRowPurpose(r.Purpose, stmt.Disposition); err != nil {
		return 0, RotationEvent{}, err
	}
	if stmt.OldKeyVersion != activeKeyVersion {
		return 0, RotationEvent{}, fmt.Errorf("%w: rotation old key version does not match active key version", ErrInvalidRotation)
	}
	oldMD, err := keys.ResolveKey(ctx, stmt.OldKeyVersion)
	if err != nil {
		return 0, RotationEvent{}, fmt.Errorf("%w", ErrKeyUnavailable)
	}
	if err := validateKeyMetadata(oldMD, stmt.OldKeyVersion); err != nil {
		return 0, RotationEvent{}, err
	}
	// The rotation row itself was verified with rowMD; the old rotation key
	// must be the same trusted public key (no key substitution between row
	// signature verification and cross-signature validation).
	if subtle.ConstantTimeCompare(oldMD.PublicKey, rowMD.PublicKey) != 1 {
		return 0, RotationEvent{}, fmt.Errorf("%w: rotation old key does not match row signing key", ErrInvalidRotation)
	}
	newMD, err := keys.ResolveKey(ctx, stmt.NewKeyVersion)
	if err != nil {
		return 0, RotationEvent{}, fmt.Errorf("%w", ErrKeyUnavailable)
	}
	if err := validateKeyMetadata(newMD, stmt.NewKeyVersion); err != nil {
		return 0, RotationEvent{}, err
	}
	if oldMD.Algorithm != stmt.OldAlgorithm || newMD.Algorithm != stmt.NewAlgorithm {
		return 0, RotationEvent{}, fmt.Errorf("%w: rotation algorithm does not match key metadata", ErrInvalidRotation)
	}
	if subtle.ConstantTimeCompare(newMD.PublicKey, stmt.NewPublicKey) != 1 {
		return 0, RotationEvent{}, fmt.Errorf("%w: rotation new public key does not match key metadata", ErrInvalidRotation)
	}
	if oldMD.RootLineage != stmt.RootLineage || newMD.RootLineage != stmt.RootLineage {
		return 0, RotationEvent{}, fmt.Errorf("%w: rotation root lineage mismatch", ErrInvalidRotation)
	}
	msg, err := RotationSigningMessage(stmt)
	if err != nil {
		return 0, RotationEvent{}, err
	}
	// Owner decision 2026-12-16: the rotation record is signed by BOTH keys
	// (old authorizes, new proves possession). Both signatures authenticate the
	// v2 disposition and key purpose; missing/invalid signatures fail closed.
	if len(rot.OldSignature) != ed25519.SignatureSize || len(rot.NewSignature) != ed25519.SignatureSize {
		return 0, RotationEvent{}, fmt.Errorf("%w: rotation requires both old-key authorizing and new-key possession signatures", ErrInvalidRotation)
	}
	if !ed25519.Verify(oldMD.PublicKey, msg, rot.OldSignature) {
		return 0, RotationEvent{}, fmt.Errorf("%w: rotation old key authorizing signature invalid", ErrInvalidRotation)
	}
	if !ed25519.Verify(newMD.PublicKey, msg, rot.NewSignature) {
		return 0, RotationEvent{}, fmt.Errorf("%w: rotation new key possession signature invalid", ErrInvalidRotation)
	}
	return stmt.NewKeyVersion, rot, nil
}
