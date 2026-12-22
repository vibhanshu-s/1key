package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"1api.local/core/internal/store"
)

func TestVerifyEmptyLogOK(t *testing.T) {
	st := migratedStore(t)
	key := newTestKey(t, 1, "lineage-1")
	v := mustNewVerifier(t, &mapResolver{keys: map[uint64]KeyMetadata{1: key.metadata(KeyStatusActive)}})
	report, err := v.Verify(context.Background(), st)
	if err != nil {
		t.Fatalf("Verify empty log: %v", err)
	}
	if report.Rows != 0 || report.HeadSeq != 0 {
		t.Errorf("report = %+v, want zero rows", report)
	}
}

func TestVerifyValidChainWithKeyRotation(t *testing.T) {
	st := migratedStore(t)
	ctx := context.Background()
	key1 := newTestKey(t, 1, "lineage-1")
	key2 := newTestKey(t, 2, "lineage-1")
	signer := &staticSigner{key: key1.signingKey()}
	a := mustNewAppender(t, signer)
	base := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)

	mustAppend(t, a, st, testEvent(base, "first", "actor", "{}"))
	mustAppend(t, a, st, testEvent(base.Add(time.Second), "second", "actor", "{}"))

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
	rotEv := buildRotationEvent(t, stmt, key1.priv, key2.priv)
	mustAppend(t, a, st, rotationInputEvent(t, base.Add(2*time.Second), rotEv))

	// Subsequent appends use the new active key.
	signer.key = key2.signingKey()
	mustAppend(t, a, st, testEvent(base.Add(3*time.Second), "third", "actor", "{}"))
	mustAppend(t, a, st, testEvent(base.Add(4*time.Second), "fourth", "actor", "{}"))

	resolver := &mapResolver{keys: map[uint64]KeyMetadata{
		1: key1.metadata(KeyStatusRetired),
		2: key2.metadata(KeyStatusActive),
	}}
	v := mustNewVerifier(t, resolver)
	report, err := v.Verify(ctx, st)
	if err != nil {
		t.Fatalf("Verify rotation chain: %v", err)
	}
	if report.Rows != 5 || report.HeadSeq != 5 {
		t.Errorf("report = %+v, want rows=5 headSeq=5", report)
	}
	rows := readRows(t, st)
	if report.HeadHash != rows[4].RowHash {
		t.Errorf("HeadHash mismatch")
	}
}

func TestVerifyRetiredKeySignatureStillValid(t *testing.T) {
	st := migratedStore(t)
	key := newTestKey(t, 1, "lineage-1")
	a := mustNewAppender(t, &staticSigner{key: key.signingKey()})
	mustAppend(t, a, st, testEvent(time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC), "evt", "actor", "{}"))
	v := mustNewVerifier(t, &mapResolver{keys: map[uint64]KeyMetadata{1: key.metadata(KeyStatusRetired)}})
	if _, err := v.Verify(context.Background(), st); err != nil {
		t.Fatalf("Verify with retired historical key: %v", err)
	}
}

func TestVerifyRevokedKeyFlaggedFailClosed(t *testing.T) {
	st := migratedStore(t)
	key := newTestKey(t, 1, "lineage-1")
	a := mustNewAppender(t, &staticSigner{key: key.signingKey()})
	ts := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	mustAppend(t, a, st, testEvent(ts, "evt1", "actor", "{}"))
	mustAppend(t, a, st, testEvent(ts.Add(time.Second), "evt2", "actor", "{}"))
	v := mustNewVerifier(t, &mapResolver{keys: map[uint64]KeyMetadata{1: key.metadata(KeyStatusRevoked)}})
	report, err := v.Verify(context.Background(), st)
	if err == nil {
		t.Fatal("Verify succeeded with revoked key signatures")
	}
	if !errors.Is(err, ErrRevokedKeySignature) {
		t.Fatalf("error = %v, want ErrRevokedKeySignature", err)
	}
	if len(report.RevokedKeySignatures) != 2 || report.RevokedKeySignatures[0] != 1 || report.RevokedKeySignatures[1] != 2 {
		t.Errorf("RevokedKeySignatures = %v, want [1 2]", report.RevokedKeySignatures)
	}
}

func TestVerifyDetectsSingleRowTampering(t *testing.T) {
	base := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name      string
		sql       string
		args      []any
		wantError error
	}{
		{"modify actor", `UPDATE audit_log SET actor = 'mallory' WHERE seq = 2`, nil, ErrTampered},
		{"modify details", `UPDATE audit_log SET details = '{"tampered":true}' WHERE seq = 2`, nil, ErrTampered},
		{"modify timestamp", `UPDATE audit_log SET timestamp = '2026-12-16T00:00:09Z' WHERE seq = 2`, nil, ErrTampered},
		{"modify event type", `UPDATE audit_log SET event_type = 'other' WHERE seq = 2`, nil, ErrTampered},
		{"modify scope", `UPDATE audit_log SET scope_org = 'org-2' WHERE seq = 2`, nil, ErrTampered},
		{"modify purpose", `UPDATE audit_log SET purpose = 'other' WHERE seq = 2`, nil, ErrTampered},
		{"modify row_hash", `UPDATE audit_log SET row_hash = zeroblob(32) WHERE seq = 2`, nil, ErrTampered},
		{"modify prev_hash", `UPDATE audit_log SET prev_hash = zeroblob(32) WHERE seq = 2`, nil, ErrTampered},
		{"modify signature", `UPDATE audit_log SET signature = zeroblob(64) WHERE seq = 2`, nil, ErrTampered},
		{"modify key_version", `UPDATE audit_log SET key_version = 2 WHERE seq = 2`, nil, ErrKeyNotActive},
		{"unknown algorithm", `UPDATE audit_log SET sig_alg = 'RSA' WHERE seq = 2`, nil, ErrUnsupportedAlgorithm},
		{"revoked algorithm field", `UPDATE audit_log SET sig_alg = '' WHERE seq = 2`, nil, ErrUnsupportedAlgorithm},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := migratedStore(t)
			key1 := newTestKey(t, 1, "lineage-1")
			key2 := newTestKey(t, 2, "lineage-1")
			a := mustNewAppender(t, &staticSigner{key: key1.signingKey()})
			mustAppend(t, a, st, testEvent(base, "evt1", "actor", "{}"))
			mustAppend(t, a, st, testEvent(base.Add(time.Second), "evt2", "actor", `{"v":2}`))
			mustAppend(t, a, st, testEvent(base.Add(2*time.Second), "evt3", "actor", "{}"))

			dropAuditWriteProtection(t, st)
			execSQL(t, st, tc.sql, tc.args...)
			tampered := readRows(t, st)

			resolver := &mapResolver{keys: map[uint64]KeyMetadata{
				1: key1.metadata(KeyStatusActive),
				2: key2.metadata(KeyStatusActive),
			}}
			v := mustNewVerifier(t, resolver)
			_, err := v.Verify(context.Background(), st)
			if err == nil {
				t.Fatal("Verify accepted tampered row")
			}
			if tc.wantError != nil && !errors.Is(err, tc.wantError) {
				t.Errorf("error = %v, want %v", err, tc.wantError)
			}
			// Verifier is read-only: tampered rows remain as-is (evidence preserved).
			after := readRows(t, st)
			if len(after) != len(tampered) {
				t.Fatalf("Verifier changed row count: %d -> %d", len(tampered), len(after))
			}
			for i := range tampered {
				if after[i].Seq != tampered[i].Seq ||
					after[i].Timestamp != tampered[i].Timestamp ||
					after[i].EventType != tampered[i].EventType ||
					after[i].Actor != tampered[i].Actor ||
					after[i].ScopeOrg != tampered[i].ScopeOrg ||
					after[i].Purpose != tampered[i].Purpose ||
					after[i].Details != tampered[i].Details ||
					after[i].PrevHash != tampered[i].PrevHash ||
					after[i].RowHash != tampered[i].RowHash ||
					after[i].SigAlg != tampered[i].SigAlg ||
					after[i].KeyVersion != tampered[i].KeyVersion ||
					!bytes.Equal(after[i].Signature, tampered[i].Signature) {
					t.Errorf("Verifier modified tampered row %d", i)
				}
			}
		})
	}
}

func TestVerifyDetectsDeletionOfRetainedRows(t *testing.T) {
	base := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	for _, seq := range []int{1, 2} {
		t.Run(fmt.Sprintf("delete seq %d", seq), func(t *testing.T) {
			st := migratedStore(t)
			key := newTestKey(t, 1, "lineage-1")
			a := mustNewAppender(t, &staticSigner{key: key.signingKey()})
			for i := 0; i < 3; i++ {
				mustAppend(t, a, st, testEvent(base.Add(time.Duration(i)*time.Second), "evt", "actor", "{}"))
			}
			dropAuditWriteProtection(t, st)
			execSQL(t, st, `DELETE FROM audit_log WHERE seq = ?`, seq)

			v := mustNewVerifier(t, &mapResolver{keys: map[uint64]KeyMetadata{1: key.metadata(KeyStatusActive)}})
			_, err := v.Verify(context.Background(), st)
			if err == nil {
				t.Fatalf("Verify accepted deleted row seq=%d", seq)
			}
			if !errors.Is(err, ErrTampered) {
				t.Errorf("error = %v, want ErrTampered", err)
			}
		})
	}
}

func TestVerifyDetectsReordering(t *testing.T) {
	st := migratedStore(t)
	key := newTestKey(t, 1, "lineage-1")
	a := mustNewAppender(t, &staticSigner{key: key.signingKey()})
	base := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	mustAppend(t, a, st, testEvent(base, "evt1", "actor", "{}"))
	mustAppend(t, a, st, testEvent(base.Add(time.Second), "evt2", "actor", "{}"))
	mustAppend(t, a, st, testEvent(base.Add(2*time.Second), "evt3", "actor", "{}"))

	dropAuditWriteProtection(t, st)
	// Swap seq 1 and seq 2 using a temporary value to satisfy the PK.
	execSQL(t, st, `UPDATE audit_log SET seq = 100 WHERE seq = 1`)
	execSQL(t, st, `UPDATE audit_log SET seq = 1 WHERE seq = 2`)
	execSQL(t, st, `UPDATE audit_log SET seq = 2 WHERE seq = 100`)

	v := mustNewVerifier(t, &mapResolver{keys: map[uint64]KeyMetadata{1: key.metadata(KeyStatusActive)}})
	_, err := v.Verify(context.Background(), st)
	if err == nil {
		t.Fatal("Verify accepted reordered rows")
	}
	if !errors.Is(err, ErrTampered) {
		t.Errorf("error = %v, want ErrTampered", err)
	}
}

func TestVerifyDetectsInsertedRowGap(t *testing.T) {
	st := migratedStore(t)
	key := newTestKey(t, 1, "lineage-1")
	a := mustNewAppender(t, &staticSigner{key: key.signingKey()})
	base := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	mustAppend(t, a, st, testEvent(base, "evt1", "actor", "{}"))
	mustAppend(t, a, st, testEvent(base.Add(time.Second), "evt2", "actor", "{}"))

	dropAuditWriteProtection(t, st)
	// Insert an extra row at seq 4 (gap after seq 2); forged row cannot be
	// validly signed/chain-linked anyway, but the gap is detected first.
	execSQL(t, st, `INSERT INTO audit_log
		(seq, timestamp, event_type, actor, scope_org, purpose, details, prev_hash, row_hash, sig_alg, key_version, signature)
		SELECT 4, timestamp, 'inserted', actor, scope_org, purpose, details, prev_hash, zeroblob(32), sig_alg, key_version, signature
		FROM audit_log WHERE seq = 2`)

	v := mustNewVerifier(t, &mapResolver{keys: map[uint64]KeyMetadata{1: key.metadata(KeyStatusActive)}})
	_, err := v.Verify(context.Background(), st)
	if err == nil {
		t.Fatal("Verify accepted inserted row with sequence gap")
	}
	if !errors.Is(err, ErrTampered) {
		t.Errorf("error = %v, want ErrTampered", err)
	}
}

func TestVerifyUnmigratedStoreFailsClosed(t *testing.T) {
	st := openTestStore(t)
	key := newTestKey(t, 1, "lineage-1")
	v := mustNewVerifier(t, &mapResolver{keys: map[uint64]KeyMetadata{1: key.metadata(KeyStatusActive)}})
	_, err := v.Verify(context.Background(), st)
	if err == nil {
		t.Fatal("Verify succeeded on unmigrated store")
	}
	if !errors.Is(err, ErrSchemaUnsupported) {
		t.Fatalf("error = %v, want ErrSchemaUnsupported", err)
	}
}

func TestVerifyEnforcesAuditSchemaVersion(t *testing.T) {
	base := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name   string
		mutate string
	}{
		{"version 2", `UPDATE audit_schema_meta SET version = 2 WHERE id = 1`},
		{"version 0", `UPDATE audit_schema_meta SET version = 0 WHERE id = 1`},
		{"missing schema row", `DELETE FROM audit_schema_meta WHERE id = 1`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := migratedStore(t)
			key := newTestKey(t, 1, "lineage-1")
			a := mustNewAppender(t, &staticSigner{key: key.signingKey()})
			mustAppend(t, a, st, testEvent(base, "evt", "actor", "{}"))
			execSQL(t, st, tc.mutate)

			v := mustNewVerifier(t, &mapResolver{keys: map[uint64]KeyMetadata{1: key.metadata(KeyStatusActive)}})
			_, err := v.Verify(context.Background(), st)
			if err == nil {
				t.Fatalf("Verify succeeded despite %s", tc.name)
			}
			if !errors.Is(err, ErrSchemaUnsupported) {
				t.Fatalf("error = %v, want ErrSchemaUnsupported", err)
			}
		})
	}
}

type blockingResolver struct {
	started chan struct{}
}

func (r *blockingResolver) ResolveKey(ctx context.Context, _ uint64) (KeyMetadata, error) {
	close(r.started)
	<-ctx.Done()
	return KeyMetadata{}, ctx.Err()
}

func TestVerifyResolverCancellationReturnsFailClosed(t *testing.T) {
	st := migratedStore(t)
	key := newTestKey(t, 1, "lineage-1")
	a := mustNewAppender(t, &staticSigner{key: key.signingKey()})
	mustAppend(t, a, st, testEvent(time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC), "evt", "actor", "{}"))

	resolver := &blockingResolver{started: make(chan struct{})}
	v := mustNewVerifier(t, resolver)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		_, err := v.Verify(ctx, st)
		done <- err
	}()
	select {
	case <-resolver.started:
	case <-time.After(2 * time.Second):
		t.Fatal("Verify did not call resolver")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, ErrKeyUnavailable) {
			t.Fatalf("error = %v, want ErrKeyUnavailable", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Verify did not return promptly after context cancellation")
	}
}

func TestVerifyDetectsForgedChainWithAttackerKey(t *testing.T) {
	st := migratedStore(t)
	key := newTestKey(t, 1, "lineage-1")
	a := mustNewAppender(t, &staticSigner{key: key.signingKey()})
	base := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	mustAppend(t, a, st, testEvent(base, "evt1", "actor", "{}"))
	mustAppend(t, a, st, testEvent(base.Add(time.Second), "evt2", "actor", "{}"))

	dropAuditWriteProtection(t, st)
	_, attackerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("attacker key: %v", err)
	}
	rows := readRows(t, st)
	rows[0].Details = `{"forged":true}`
	rows[0].Actor = "mallory"
	for i := range rows {
		if i > 0 {
			rows[i].PrevHash = rows[i-1].RowHash
		}
		h, err := ComputeRowHash(rows[i])
		if err != nil {
			t.Fatalf("ComputeRowHash: %v", err)
		}
		rows[i].RowHash = h
		msg, err := RowSigningMessage(rows[i])
		if err != nil {
			t.Fatalf("RowSigningMessage: %v", err)
		}
		rows[i].Signature = ed25519.Sign(attackerPriv, msg)
		execSQL(t, st,
			`UPDATE audit_log SET details = ?, actor = ?, prev_hash = ?, row_hash = ?, signature = ? WHERE seq = ?`,
			rows[i].Details, rows[i].Actor, rows[i].PrevHash[:], rows[i].RowHash[:], rows[i].Signature, rows[i].Seq)
	}

	v := mustNewVerifier(t, &mapResolver{keys: map[uint64]KeyMetadata{1: key.metadata(KeyStatusActive)}})
	_, err = v.Verify(context.Background(), st)
	if err == nil {
		t.Fatal("Verify accepted chain forged with attacker key")
	}
	if !errors.Is(err, ErrTampered) {
		t.Errorf("error = %v, want ErrTampered", err)
	}
}

func TestVerifyKeyVersionNotActiveAtSeq(t *testing.T) {
	st := migratedStore(t)
	key1 := newTestKey(t, 1, "lineage-1")
	key2 := newTestKey(t, 2, "lineage-1")
	signer := &staticSigner{key: key1.signingKey()}
	a := mustNewAppender(t, signer)
	base := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	mustAppend(t, a, st, testEvent(base, "evt1", "actor", "{}"))

	// No rotation event recorded; appending with key version 2 must be
	// rejected by the verifier at that seq.
	signer.key = key2.signingKey()
	mustAppend(t, a, st, testEvent(base.Add(time.Second), "evt2", "actor", "{}"))

	v := mustNewVerifier(t, &mapResolver{keys: map[uint64]KeyMetadata{
		1: key1.metadata(KeyStatusActive),
		2: key2.metadata(KeyStatusActive),
	}})
	_, err := v.Verify(context.Background(), st)
	if err == nil {
		t.Fatal("Verify accepted key version that was not active at seq")
	}
	if !errors.Is(err, ErrKeyNotActive) {
		t.Errorf("error = %v, want ErrKeyNotActive", err)
	}
}

func TestVerifyKeyMetadataAndResolverFailClosed(t *testing.T) {
	base := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)

	t.Run("resolver error sanitized", func(t *testing.T) {
		st := migratedStore(t)
		key := newTestKey(t, 1, "lineage-1")
		a := mustNewAppender(t, &staticSigner{key: key.signingKey()})
		mustAppend(t, a, st, testEvent(base, "evt", "actor", "{}"))
		resolver := &mapResolver{keys: map[uint64]KeyMetadata{}, err: errors.New("provider failure canary=" + canarySecret)}
		v := mustNewVerifier(t, resolver)
		_, err := v.Verify(context.Background(), st)
		if !errors.Is(err, ErrKeyUnavailable) {
			t.Fatalf("error = %v, want ErrKeyUnavailable", err)
		}
		if strings.Contains(err.Error(), canarySecret) {
			t.Errorf("error leaked resolver canary: %v", err)
		}
	})

	t.Run("unknown key version", func(t *testing.T) {
		st := migratedStore(t)
		key := newTestKey(t, 1, "lineage-1")
		a := mustNewAppender(t, &staticSigner{key: key.signingKey()})
		mustAppend(t, a, st, testEvent(base, "evt", "actor", "{}"))
		v := mustNewVerifier(t, &mapResolver{keys: map[uint64]KeyMetadata{}})
		_, err := v.Verify(context.Background(), st)
		if !errors.Is(err, ErrKeyUnavailable) {
			t.Fatalf("error = %v, want ErrKeyUnavailable", err)
		}
	})

	t.Run("algorithm mismatch metadata", func(t *testing.T) {
		st := migratedStore(t)
		key := newTestKey(t, 1, "lineage-1")
		a := mustNewAppender(t, &staticSigner{key: key.signingKey()})
		mustAppend(t, a, st, testEvent(base, "evt", "actor", "{}"))
		md := key.metadata(KeyStatusActive)
		md.Algorithm = "RSA"
		v := mustNewVerifier(t, &mapResolver{keys: map[uint64]KeyMetadata{1: md}})
		_, err := v.Verify(context.Background(), st)
		if err == nil {
			t.Fatal("Verify accepted algorithm mismatch metadata")
		}
		if !errors.Is(err, ErrKeyMetadata) && !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Errorf("error = %v, want ErrKeyMetadata or ErrUnsupportedAlgorithm", err)
		}
	})

	t.Run("invalid public key length", func(t *testing.T) {
		st := migratedStore(t)
		key := newTestKey(t, 1, "lineage-1")
		a := mustNewAppender(t, &staticSigner{key: key.signingKey()})
		mustAppend(t, a, st, testEvent(base, "evt", "actor", "{}"))
		md := key.metadata(KeyStatusActive)
		md.PublicKey = md.PublicKey[:10]
		v := mustNewVerifier(t, &mapResolver{keys: map[uint64]KeyMetadata{1: md}})
		_, err := v.Verify(context.Background(), st)
		if !errors.Is(err, ErrKeyMetadata) {
			t.Fatalf("error = %v, want ErrKeyMetadata", err)
		}
	})

	t.Run("invalid key status", func(t *testing.T) {
		st := migratedStore(t)
		key := newTestKey(t, 1, "lineage-1")
		a := mustNewAppender(t, &staticSigner{key: key.signingKey()})
		mustAppend(t, a, st, testEvent(base, "evt", "actor", "{}"))
		md := key.metadata(KeyStatus("bogus"))
		v := mustNewVerifier(t, &mapResolver{keys: map[uint64]KeyMetadata{1: md}})
		_, err := v.Verify(context.Background(), st)
		if !errors.Is(err, ErrKeyMetadata) {
			t.Fatalf("error = %v, want ErrKeyMetadata", err)
		}
	})

	t.Run("metadata key version zero", func(t *testing.T) {
		st := migratedStore(t)
		key := newTestKey(t, 1, "lineage-1")
		a := mustNewAppender(t, &staticSigner{key: key.signingKey()})
		mustAppend(t, a, st, testEvent(base, "evt", "actor", "{}"))
		md := key.metadata(KeyStatusActive)
		md.KeyVersion = 0
		v := mustNewVerifier(t, &mapResolver{keys: map[uint64]KeyMetadata{1: md}})
		_, err := v.Verify(context.Background(), st)
		if !errors.Is(err, ErrKeyMetadata) {
			t.Fatalf("error = %v, want ErrKeyMetadata", err)
		}
	})

	t.Run("nil resolver", func(t *testing.T) {
		if _, err := NewVerifier(nil); err == nil {
			t.Fatal("NewVerifier(nil) succeeded")
		}
	})
}

func TestVerifyRotationValidationRejectsBadCrossSignaturesAndMetadata(t *testing.T) {
	base := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	type setup struct {
		name    string
		mutate  func(t *testing.T, rot *RotationEvent, key1, key2 testKey, resolver *mapResolver)
		wantErr error
	}

	cases := []setup{
		{
			name: "bad new cross signature",
			mutate: func(t *testing.T, rot *RotationEvent, key1, key2 testKey, _ *mapResolver) {
				_, attackerPriv, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatalf("attacker key: %v", err)
				}
				msg, err := RotationSigningMessage(rot.Statement)
				if err != nil {
					t.Fatalf("RotationSigningMessage: %v", err)
				}
				rot.NewSignature = ed25519.Sign(attackerPriv, msg)
			},
			wantErr: ErrInvalidRotation,
		},
		{
			name: "bad old cross signature",
			mutate: func(t *testing.T, rot *RotationEvent, key1, key2 testKey, _ *mapResolver) {
				rot.OldSignature = make([]byte, 64)
			},
			wantErr: ErrInvalidRotation,
		},
		{
			name: "new public key mismatch metadata",
			mutate: func(t *testing.T, rot *RotationEvent, key1, key2 testKey, _ *mapResolver) {
				other := newTestKey(t, 99, "lineage-1")
				rot.Statement.NewPublicKey = other.pub
				msg, err := RotationSigningMessage(rot.Statement)
				if err != nil {
					t.Fatalf("RotationSigningMessage: %v", err)
				}
				rot.OldSignature = ed25519.Sign(key1.priv, msg)
				rot.NewSignature = ed25519.Sign(key2.priv, msg)
			},
			wantErr: ErrInvalidRotation,
		},
		{
			name: "lineage mismatch metadata",
			mutate: func(t *testing.T, rot *RotationEvent, key1, key2 testKey, _ *mapResolver) {
				rot.Statement.RootLineage = "other-lineage"
				msg, err := RotationSigningMessage(rot.Statement)
				if err != nil {
					t.Fatalf("RotationSigningMessage: %v", err)
				}
				rot.OldSignature = ed25519.Sign(key1.priv, msg)
				rot.NewSignature = ed25519.Sign(key2.priv, msg)
			},
			wantErr: ErrInvalidRotation,
		},
		{
			name: "old key version not active",
			mutate: func(t *testing.T, rot *RotationEvent, key1, key2 testKey, _ *mapResolver) {
				// Rotation says old=2->new=3 while active is 1; parse accepts
				// consecutive versions but verifier rejects mismatch with active.
				key3 := newTestKey(t, 3, "lineage-1")
				rot.Statement.OldKeyVersion = 2
				rot.Statement.NewKeyVersion = 3
				rot.Statement.NewPublicKey = key3.pub
				msg, err := RotationSigningMessage(rot.Statement)
				if err != nil {
					t.Fatalf("RotationSigningMessage: %v", err)
				}
				rot.OldSignature = ed25519.Sign(key2.priv, msg)
				rot.NewSignature = ed25519.Sign(key3.priv, msg)
			},
			wantErr: ErrInvalidRotation,
		},
		{
			name: "unknown new key metadata",
			mutate: func(t *testing.T, rot *RotationEvent, key1, key2 testKey, resolver *mapResolver) {
				delete(resolver.keys, 2)
			},
			wantErr: ErrKeyUnavailable,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := migratedStore(t)
			key1 := newTestKey(t, 1, "lineage-1")
			key2 := newTestKey(t, 2, "lineage-1")
			signer := &staticSigner{key: key1.signingKey()}
			a := mustNewAppender(t, signer)
			resolver := &mapResolver{keys: map[uint64]KeyMetadata{
				1: key1.metadata(KeyStatusRetired),
				2: key2.metadata(KeyStatusActive),
			}}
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
			rot := buildRotationEvent(t, stmt, key1.priv, key2.priv)
			tc.mutate(t, &rot, key1, key2, resolver)
			mustAppend(t, a, st, rotationInputEvent(t, base, rot))

			v := mustNewVerifier(t, resolver)
			_, err := v.Verify(context.Background(), st)
			if err == nil {
				t.Fatal("Verify accepted invalid rotation event")
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestVerifyMalformedRotationDetailsFailClosed(t *testing.T) {
	cases := map[string]string{
		"not json":       `not-json`,
		"reserved field": `{"statement_version":2,"key_purpose":"audit_signing","old_key_version":1,"new_key_version":2,"old_algorithm":"Ed25519","new_algorithm":"Ed25519","new_public_key":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=","root_lineage":"lineage-1","reason":"x","disposition":"retired","old_signature":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==","new_signature":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==","dual_sig_reserved":[{}]}`,
	}
	for name, details := range cases {
		t.Run(name, func(t *testing.T) {
			st := migratedStore(t)
			key := newTestKey(t, 1, "lineage-1")
			a := mustNewAppender(t, &staticSigner{key: key.signingKey()})
			ev := testEvent(time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC), EventKeyRotation, "admin", details)
			mustAppend(t, a, st, ev)
			v := mustNewVerifier(t, &mapResolver{keys: map[uint64]KeyMetadata{1: key.metadata(KeyStatusActive)}})
			_, err := v.Verify(context.Background(), st)
			if err == nil {
				t.Fatal("Verify accepted malformed rotation details")
			}
			if !errors.Is(err, ErrInvalidRotation) {
				t.Fatalf("error = %v, want ErrInvalidRotation", err)
			}
		})
	}
}

type funcResolver struct {
	fn func(context.Context, uint64) (KeyMetadata, error)
}

func (r funcResolver) ResolveKey(ctx context.Context, version uint64) (KeyMetadata, error) {
	return r.fn(ctx, version)
}

func TestVerifyRotationOldKeyDoesNotMatchRowSigningKey(t *testing.T) {
	st := migratedStore(t)
	key1 := newTestKey(t, 1, "lineage-1")
	key2 := newTestKey(t, 2, "lineage-1")
	altKey := newTestKey(t, 1, "lineage-1")
	a := mustNewAppender(t, &staticSigner{key: key1.signingKey()})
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
	rot := buildRotationEvent(t, stmt, key1.priv, key2.priv)
	mustAppend(t, a, st, rotationInputEvent(t, time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC), rot))

	// First resolution of version 1 is used to verify the row signature;
	// the rotation validation's second resolution returns a different public
	// key for the same version (simulating inconsistent/untrusted metadata).
	callsV1 := 0
	resolver := funcResolver{fn: func(_ context.Context, version uint64) (KeyMetadata, error) {
		switch version {
		case 1:
			callsV1++
			if callsV1 == 1 {
				return key1.metadata(KeyStatusRetired), nil
			}
			return altKey.metadata(KeyStatusRetired), nil
		case 2:
			return key2.metadata(KeyStatusActive), nil
		default:
			return KeyMetadata{}, ErrKeyUnavailable
		}
	}}
	v := mustNewVerifier(t, resolver)
	_, err := v.Verify(context.Background(), st)
	if err == nil {
		t.Fatal("Verify accepted rotation old key that differs from row signing key")
	}
	if !errors.Is(err, ErrInvalidRotation) {
		t.Fatalf("error = %v, want ErrInvalidRotation", err)
	}
	if callsV1 < 2 {
		t.Fatalf("expected resolver to be called twice for key version 1, got %d", callsV1)
	}
}

func TestVerifyRotationVersionOverflowFailsClosed(t *testing.T) {
	st := migratedStore(t)
	key := newTestKey(t, 1, "lineage-1")
	a := mustNewAppender(t, &staticSigner{key: key.signingKey()})
	validDetails, err := EncodeRotationEvent(testRotationEvent())
	if err != nil {
		t.Fatalf("EncodeRotationEvent: %v", err)
	}
	overflowDetails := strings.Replace(validDetails,
		`"old_key_version":1,"new_key_version":2`,
		`"old_key_version":18446744073709551615,"new_key_version":0`, 1)
	if overflowDetails == validDetails {
		t.Fatal("test setup failed to substitute overflow versions")
	}
	ev := testEvent(time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC), EventKeyRotation, "admin", overflowDetails)
	mustAppend(t, a, st, ev)

	v := mustNewVerifier(t, &mapResolver{keys: map[uint64]KeyMetadata{1: key.metadata(KeyStatusActive)}})
	_, err = v.Verify(context.Background(), st)
	if err == nil {
		t.Fatal("Verify accepted rotation statement with overflowing key versions")
	}
	if !errors.Is(err, ErrInvalidRotation) {
		t.Fatalf("error = %v, want ErrInvalidRotation", err)
	}
}

func TestVerifyRootLineageRecoveryFailsClosedOutsideT017(t *testing.T) {
	st := migratedStore(t)
	key := newTestKey(t, 1, "lineage-1")
	a := mustNewAppender(t, &staticSigner{key: key.signingKey()})
	mustAppend(t, a, st, testEvent(time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC), EventRootLineageRecovery, "admin", "{}"))
	v := mustNewVerifier(t, &mapResolver{keys: map[uint64]KeyMetadata{1: key.metadata(KeyStatusActive)}})
	_, err := v.Verify(context.Background(), st)
	if err == nil {
		t.Fatal("Verify accepted root-lineage recovery event without T018/T022 validation")
	}
	if !errors.Is(err, ErrLineageRecoveryUnsupported) {
		t.Fatalf("error = %v, want ErrLineageRecoveryUnsupported", err)
	}
}

func TestVerifyClosedStoreFailsClosed(t *testing.T) {
	st := migratedStore(t)
	key := newTestKey(t, 1, "lineage-1")
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	v := mustNewVerifier(t, &mapResolver{keys: map[uint64]KeyMetadata{1: key.metadata(KeyStatusActive)}})
	if _, err := v.Verify(context.Background(), st); err == nil {
		t.Fatal("Verify succeeded on closed store")
	}
}

func TestVerifyPersistenceAcrossReopen(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/1api.db"
	ctx := context.Background()
	key := newTestKey(t, 1, "lineage-1")
	{
		storeInitForTest(t, path)
		st, err := storeOpenForTest(t, path)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		if err := Migrate(ctx, st); err != nil {
			t.Fatalf("Migrate: %v", err)
		}
		a := mustNewAppender(t, &staticSigner{key: key.signingKey()})
		mustAppend(t, a, st, testEvent(time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC), "evt", "actor", "{}"))
		if err := st.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
	}
	st, err := storeOpenForTest(t, path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer st.Close()
	v := mustNewVerifier(t, &mapResolver{keys: map[uint64]KeyMetadata{1: key.metadata(KeyStatusActive)}})
	report, err := v.Verify(ctx, st)
	if err != nil {
		t.Fatalf("Verify after reopen: %v", err)
	}
	if report.Rows != 1 || report.HeadSeq != 1 {
		t.Errorf("report after reopen = %+v", report)
	}
}

func TestVerifyErrMessagesDoNotLeakCanary(t *testing.T) {
	st := migratedStore(t)
	key := newTestKey(t, 1, "lineage-1")
	a := mustNewAppender(t, &staticSigner{key: key.signingKey()})
	mustAppend(t, a, st, testEvent(time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC), "evt", "actor", "{}"))
	privHex := hex.EncodeToString(key.priv)
	v := mustNewVerifier(t, &mapResolver{keys: map[uint64]KeyMetadata{1: key.metadata(KeyStatusActive)}})
	// Sanity: valid verification error-free. Then mutate row_hash to trigger
	// a tamper error and ensure no key material is present.
	dropAuditWriteProtection(t, st)
	if err := st.WriteTx(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(context.Background(), `UPDATE audit_log SET row_hash = zeroblob(32) WHERE seq = 1`)
		return err
	}); err != nil {
		t.Fatalf("tamper: %v", err)
	}
	_, err := v.Verify(context.Background(), st)
	if err == nil {
		t.Fatal("expected tamper error")
	}
	if strings.Contains(err.Error(), privHex) || strings.Contains(err.Error(), canarySecret) {
		t.Errorf("verify error leaked key material/canary: %v", err)
	}
}

// Someone with an older copy of the data can join two genuine logs: every row
// is signed and numbered correctly, only the link between them does not fit.
func TestVerifyDetectsJoinedLogs(t *testing.T) {
	base := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	key := newTestKey(t, 1, "lineage-1")
	st, older := migratedStore(t), migratedStore(t)
	for _, x := range []struct {
		to     *store.Store
		second string
	}{{st, "key_used"}, {older, "nothing"}} {
		a := mustNewAppender(t, &staticSigner{key: key.signingKey()})
		mustAppend(t, a, x.to, testEvent(base, "evt1", "actor", "{}"))
		mustAppend(t, a, x.to, testEvent(base.Add(time.Second), x.second, "actor", "{}"))
		mustAppend(t, a, x.to, testEvent(base.Add(2*time.Second), "evt3", "actor", "{}"))
	}
	r := readRows(t, older)[1]
	dropAuditWriteProtection(t, st)
	execSQL(t, st, `UPDATE audit_log SET event_type = ?, prev_hash = ?, row_hash = ?, signature = ? WHERE seq = 2`, r.EventType, r.PrevHash[:], r.RowHash[:], r.Signature)
	v := mustNewVerifier(t, &mapResolver{keys: map[uint64]KeyMetadata{1: key.metadata(KeyStatusActive)}})
	if _, err := v.Verify(context.Background(), st); !errors.Is(err, ErrTampered) {
		t.Fatalf("joined logs: %v, want ErrTampered", err)
	}
}
