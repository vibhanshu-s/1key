package audit

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"1api.local/core/internal/store"
)

func TestMigrateSchemaIdempotentAndTriggersBlockUpdateDelete(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	if err := Migrate(ctx, st); err != nil {
		t.Fatalf("first Migrate: %v", err)
	}
	if err := Migrate(ctx, st); err != nil {
		t.Fatalf("second Migrate (idempotent): %v", err)
	}

	key := newTestKey(t, 1, "lineage-1")
	signer := &staticSigner{key: key.signingKey()}
	a := mustNewAppender(t, signer)
	mustAppend(t, a, st, testEvent(time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC), "first", "actor", "{}"))

	// Defence in depth: UPDATE and DELETE on audit_log are rejected.
	updateErr := st.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE audit_log SET actor = 'mallory' WHERE seq = 1`)
		return err
	})
	if updateErr == nil {
		t.Fatal("UPDATE audit_log succeeded; append-only trigger missing")
	}
	deleteErr := st.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM audit_log WHERE seq = 1`)
		return err
	})
	if deleteErr == nil {
		t.Fatal("DELETE FROM audit_log succeeded; append-only trigger missing")
	}
	rows := readRows(t, st)
	if len(rows) != 1 || rows[0].Actor != "actor" {
		t.Fatalf("audit row changed despite rejected UPDATE/DELETE: %+v", rows)
	}

	// Unknown schema version must fail closed.
	execSQL(t, st, `UPDATE audit_schema_meta SET version = 2 WHERE id = 1`)
	if err := Migrate(ctx, st); err == nil {
		t.Fatal("Migrate accepted unknown schema version")
	} else if !errors.Is(err, ErrSchemaUnsupported) {
		t.Fatalf("Migrate unknown version error = %v, want ErrSchemaUnsupported", err)
	}
}

func TestAppendChainsRowsInOrder(t *testing.T) {
	st := migratedStore(t)
	key := newTestKey(t, 1, "lineage-1")
	signer := &staticSigner{key: key.signingKey()}
	a := mustNewAppender(t, signer)
	resolver := &mapResolver{keys: map[uint64]KeyMetadata{1: key.metadata(KeyStatusActive)}}

	ts := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	// Row 1 uses the canonical vector event from canonical_test.go.
	row1 := mustAppend(t, a, st, Event{
		Timestamp: ts,
		EventType: "test_event",
		Actor:     "tester",
		ScopeOrg:  "org-1",
		Purpose:   "test",
		Details:   "{}",
	})
	row2 := mustAppend(t, a, st, testEvent(ts.Add(time.Second), "second", "actor", `{"n":2}`))
	row3 := mustAppend(t, a, st, testEvent(ts.Add(2*time.Second), "third", "actor", `{"n":3}`))

	wantHash1 := "ffc65e4218c356016c40f6754df7ee2491cc3d8e7d961e3c84f9986542e80cc8"
	if got := hex.EncodeToString(row1.RowHash[:]); got != wantHash1 {
		t.Errorf("row1.RowHash = %s, want %s", got, wantHash1)
	}
	if row1.Seq != 1 || row2.Seq != 2 || row3.Seq != 3 {
		t.Fatalf("seqs = %d,%d,%d want 1,2,3", row1.Seq, row2.Seq, row3.Seq)
	}
	if row1.PrevHash != GenesisHash {
		t.Errorf("row1.PrevHash = %x, want genesis %x", row1.PrevHash, GenesisHash)
	}
	if row2.PrevHash != row1.RowHash {
		t.Errorf("row2.PrevHash != row1.RowHash")
	}
	if row3.PrevHash != row2.RowHash {
		t.Errorf("row3.PrevHash != row2.RowHash")
	}
	if row1.RowHash == row2.RowHash || row2.RowHash == row3.RowHash {
		t.Errorf("row hashes are not distinct")
	}
	for i, r := range []Row{row1, row2, row3} {
		if r.SigAlg != AlgorithmEd25519 || r.KeyVersion != 1 || len(r.Signature) != ed25519.SignatureSize {
			t.Errorf("row%d signature fields = alg %q key %d siglen %d", i+1, r.SigAlg, r.KeyVersion, len(r.Signature))
		}
	}

	// DB rows are returned in sequence order and match returned rows.
	stored := readRows(t, st)
	if len(stored) != 3 {
		t.Fatalf("stored rows = %d, want 3", len(stored))
	}
	for i, want := range []Row{row1, row2, row3} {
		if stored[i].Seq != want.Seq || stored[i].RowHash != want.RowHash {
			t.Errorf("stored row %d = seq %d hash %x, want seq %d hash %x", i, stored[i].Seq, stored[i].RowHash, want.Seq, want.RowHash)
		}
	}

	v := mustNewVerifier(t, resolver)
	report, err := v.Verify(context.Background(), st)
	if err != nil {
		t.Fatalf("Verify valid chain: %v", err)
	}
	if report.Rows != 3 || report.HeadSeq != 3 || report.HeadHash != row3.RowHash {
		t.Errorf("report = %+v, want rows=3 headSeq=3 headHash=%x", report, row3.RowHash)
	}
}

func TestAppendRejectsInvalidEventAndWritesNothing(t *testing.T) {
	st := migratedStore(t)
	key := newTestKey(t, 1, "lineage-1")
	a := mustNewAppender(t, &staticSigner{key: key.signingKey()})
	ts := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)

	cases := map[string]Event{
		"zero timestamp":       {Timestamp: time.Time{}, EventType: "evt"},
		"empty event type":     {Timestamp: ts, EventType: ""},
		"invalid utf8 details": {Timestamp: ts, EventType: "evt", Details: string([]byte{0xff})},
		"invalid utf8 actor":   {Timestamp: ts, EventType: "evt", Actor: string([]byte{0xfe})},
	}
	for name, ev := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := a.Append(context.Background(), st, ev); err == nil {
				t.Fatalf("Append accepted invalid event (%s)", name)
			} else if !errors.Is(err, ErrInvalidEvent) {
				t.Fatalf("error = %v, want ErrInvalidEvent", err)
			}
		})
	}
	if n := queryCount(t, st, "audit_log"); n != 0 {
		t.Fatalf("audit_log rows = %d after rejected events, want 0", n)
	}
}

func TestAppendSameTransactionCommitAndRollback(t *testing.T) {
	st := migratedStore(t)
	key := newTestKey(t, 1, "lineage-1")
	signer := &staticSigner{key: key.signingKey()}
	a := mustNewAppender(t, signer)
	ctx := context.Background()
	execSQL(t, st, `CREATE TABLE effects (id INTEGER PRIMARY KEY, note TEXT NOT NULL)`)

	// Happy path: effect and audit row commit in one transaction.
	err := st.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO effects (id, note) VALUES (1, 'ok')`); err != nil {
			return err
		}
		_, err := a.AppendTx(ctx, tx, testEvent(time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC), "effect_ok", "actor", "{}"))
		return err
	})
	if err != nil {
		t.Fatalf("WriteTx happy path: %v", err)
	}
	if n := queryCount(t, st, "effects"); n != 1 {
		t.Fatalf("effects rows = %d, want 1", n)
	}
	if n := queryCount(t, st, "audit_log"); n != 1 {
		t.Fatalf("audit_log rows = %d, want 1", n)
	}

	// Failure path: signer unavailable -> whole transaction rolls back,
	// including the effect row.
	signer.err = errors.New("provider locked; canary=" + canarySecret)
	err = st.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO effects (id, note) VALUES (2, 'must-rollback')`); err != nil {
			return err
		}
		_, err := a.AppendTx(ctx, tx, testEvent(time.Date(2026, 12, 16, 0, 0, 1, 0, time.UTC), "effect_fail", "actor", "{}"))
		return err
	})
	if err == nil {
		t.Fatal("WriteTx succeeded despite failed audit append")
	}
	if n := queryCount(t, st, "effects"); n != 1 {
		t.Fatalf("effects rows = %d after rollback, want 1", n)
	}
	if n := queryCount(t, st, "audit_log"); n != 1 {
		t.Fatalf("audit_log rows = %d after rollback, want 1", n)
	}

	// Wrapper Append preserves typed error and rolls back too.
	_, err = a.Append(ctx, st, testEvent(time.Date(2026, 12, 16, 0, 0, 2, 0, time.UTC), "effect_fail2", "actor", "{}"))
	if !errors.Is(err, ErrSignerUnavailable) {
		t.Fatalf("Append error = %v, want ErrSignerUnavailable", err)
	}
	if strings.Contains(err.Error(), canarySecret) {
		t.Errorf("error leaked signer error text/canary: %v", err)
	}
	if n := queryCount(t, st, "audit_log"); n != 1 {
		t.Fatalf("audit_log rows = %d after failed Append, want 1", n)
	}

	// Existing chain still verifies after rollbacks.
	resolver := &mapResolver{keys: map[uint64]KeyMetadata{1: key.metadata(KeyStatusActive)}}
	v := mustNewVerifier(t, resolver)
	if report, err := v.Verify(ctx, st); err != nil {
		t.Fatalf("Verify after rollback: %v", err)
	} else if report.Rows != 1 {
		t.Errorf("Verify rows = %d, want 1", report.Rows)
	}
}

const canarySecret = "CANARY-SECRET-8f3a1c-DO-NOT-LEAK"

func TestAppendSignerErrorsFailClosedWithoutKeyMaterial(t *testing.T) {
	st := migratedStore(t)
	key := newTestKey(t, 1, "lineage-1")
	ctx := context.Background()
	ts := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	privHex := hex.EncodeToString(key.priv)
	privB64 := base64.StdEncoding.EncodeToString(key.priv)

	// Signer failure whose error text contains a canary must not leak into
	// the returned error.
	signer := &staticSigner{err: errors.New("provider failure canary=" + canarySecret)}
	a := mustNewAppender(t, signer)
	_, err := a.Append(ctx, st, testEvent(ts, "evt", "actor", "{}"))
	if !errors.Is(err, ErrSignerUnavailable) {
		t.Fatalf("error = %v, want ErrSignerUnavailable", err)
	}
	if strings.Contains(err.Error(), canarySecret) {
		t.Errorf("error leaked signer canary: %v", err)
	}

	// Invalid active signing keys fail closed and never echo private bytes.
	cases := []struct {
		name string
		key  SigningKey
	}{
		{"wrong algorithm", SigningKey{KeyVersion: 1, Algorithm: "RSA", PrivateKey: key.priv}},
		{"empty algorithm", SigningKey{KeyVersion: 1, Algorithm: "", PrivateKey: key.priv}},
		{"zero key version", SigningKey{KeyVersion: 0, Algorithm: AlgorithmEd25519, PrivateKey: key.priv}},
		{"short private key", SigningKey{KeyVersion: 1, Algorithm: AlgorithmEd25519, PrivateKey: key.priv[:10]}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &staticSigner{key: tc.key}
			ap := mustNewAppender(t, s)
			_, err := ap.Append(ctx, st, testEvent(ts, "evt", "actor", "{}"))
			if err == nil {
				t.Fatal("Append accepted invalid signing key")
			}
			msg := err.Error()
			if strings.Contains(msg, privHex) || strings.Contains(msg, privB64) || strings.Contains(msg, canarySecret) {
				t.Errorf("error leaked key material: %v", err)
			}
			if !errors.Is(err, ErrUnsupportedAlgorithm) && !errors.Is(err, ErrInvalidSigningKey) {
				t.Errorf("error = %v, want ErrUnsupportedAlgorithm or ErrInvalidSigningKey", err)
			}
		})
	}
	if n := queryCount(t, st, "audit_log"); n != 0 {
		t.Fatalf("audit_log rows = %d, want 0", n)
	}
}

type blockingSigner struct {
	started chan struct{}
}

func (s *blockingSigner) ActiveSigningKey(ctx context.Context) (SigningKey, error) {
	close(s.started)
	<-ctx.Done()
	return SigningKey{}, ctx.Err()
}

func TestAppendSignerCancellationReturnsFailClosed(t *testing.T) {
	st := migratedStore(t)
	signer := &blockingSigner{started: make(chan struct{})}
	a, err := NewAppender(signer)
	if err != nil {
		t.Fatalf("NewAppender: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		_, err := a.Append(ctx, st, testEvent(time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC), "evt", "actor", "{}"))
		done <- err
	}()
	select {
	case <-signer.started:
	case <-time.After(2 * time.Second):
		t.Fatal("Append did not call signer")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, ErrSignerUnavailable) {
			t.Fatalf("error = %v, want ErrSignerUnavailable", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Append did not return promptly after context cancellation")
	}
	if n := queryCount(t, st, "audit_log"); n != 0 {
		t.Fatalf("audit_log rows = %d after canceled append, want 0", n)
	}
}

func TestAppendAndMigrateRejectNilAndClosedInputs(t *testing.T) {
	ctx := context.Background()
	if _, err := NewAppender(nil); err == nil {
		t.Fatal("NewAppender(nil) succeeded")
	}
	key := newTestKey(t, 1, "lineage-1")
	a := mustNewAppender(t, &staticSigner{key: key.signingKey()})
	ts := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)

	if _, err := a.AppendTx(ctx, nil, testEvent(ts, "evt", "actor", "{}")); err == nil {
		t.Fatal("AppendTx accepted nil transaction")
	}
	if err := Migrate(ctx, nil); err == nil {
		t.Fatal("Migrate accepted nil store")
	}
	if _, err := a.Append(ctx, nil, testEvent(ts, "evt", "actor", "{}")); err == nil {
		t.Fatal("Append accepted nil store")
	}

	path := t.TempDir() + "/closed.db"
	if err := store.Init(ctx, store.Config{Path: path, BusyTimeout: 500 * time.Millisecond}); err != nil {
		t.Fatalf("store.Init: %v", err)
	}
	st, err := store.Open(ctx, store.Config{Path: path, BusyTimeout: 500 * time.Millisecond})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("store.Close: %v", err)
	}
	if err := Migrate(ctx, st); err == nil {
		t.Fatal("Migrate succeeded on closed store")
	}
	if _, err := a.Append(ctx, st, testEvent(ts, "evt", "actor", "{}")); err == nil {
		t.Fatal("Append succeeded on closed store")
	}
}
