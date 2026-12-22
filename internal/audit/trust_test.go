package audit

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"
)

// A key of another root in the database alone is never trusted: whoever can
// write to the file could put any public key there.
func TestDatabaseRowAloneIsNotTrusted(t *testing.T) {
	ctx := context.Background()
	st := migratedStore(t)
	provider := t018NewFakeProvider()
	c, err := InitializeKeyCustodian(ctx, KeyCustodianConfig{Store: st, Provider: provider})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	const now = "2026-12-23T00:00:00Z"
	execSQL(t, st, `INSERT INTO audit_root_lineages (root_lineage, status, created_at, retired_at, reason) VALUES ('other', 'retired', ?, ?, 'x')`, now, now)
	execSQL(t, st, `INSERT INTO audit_keys (purpose, key_version, algorithm_id, public_key, root_lineage, status, created_at, retired_at, reason, provider_kind, protection_level)
		SELECT purpose, 2, algorithm_id, ?, 'other', 'retired', ?, ?, 'x', provider_kind, protection_level FROM audit_keys WHERE key_version = 1`, bytes.Repeat([]byte{0x99}, 32), now, now)
	c, err = OpenKeyCustodian(ctx, KeyCustodianConfig{Store: st, Provider: provider})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.ResolveKey(ctx, 1); err != nil {
		t.Errorf("own key: %v", err)
	}
	if _, err := c.ResolveKey(ctx, 2); !errors.Is(err, ErrKeyUnavailable) {
		t.Errorf("foreign key resolved: %v", err)
	}
}

// The change and its audit row are one transaction: neither stays alone.
func TestAppendTxRollsBackWithTheChange(t *testing.T) {
	ctx := context.Background()
	st := migratedStore(t)
	execSQL(t, st, `CREATE TABLE probe (id INTEGER)`)
	a := mustNewAppender(t, &staticSigner{key: newTestKey(t, 1, "l").signingKey()})
	ev := testEvent(time.Unix(1, 0), "probe", "user", "{}")
	stop := errors.New("stop")
	run := func(ev Event, end error) error {
		return st.WriteTx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `INSERT INTO probe VALUES (1)`); err != nil {
				return err
			}
			if _, err := a.AppendTx(ctx, tx, ev); err != nil {
				return err
			}
			return end
		})
	}
	if err := run(ev, stop); err == nil {
		t.Fatal("no error")
	}
	if err := run(Event{}, nil); err == nil {
		t.Fatal("an invalid event was accepted")
	}
	if p, l := queryCount(t, st, "probe"), queryCount(t, st, "audit_log"); p != 0 || l != 0 {
		t.Fatalf("left behind: %d changes, %d rows", p, l)
	}
	if err := run(ev, nil); err != nil {
		t.Fatal(err)
	}
	if p, l := queryCount(t, st, "probe"), queryCount(t, st, "audit_log"); p != 1 || l != 1 {
		t.Fatalf("got %d changes, %d rows", p, l)
	}
}

// The purpose of a rotation row must agree with what both keys signed.
func TestVerifyRotationPurposeMustMatchDisposition(t *testing.T) {
	ctx := context.Background()
	for purpose, ok := range map[string]bool{KeyRowPurposeRotation: true, KeyRowPurposeRevocation: false, "other": false} {
		st := migratedStore(t)
		k1, k2 := newTestKey(t, 1, "l"), newTestKey(t, 2, "l")
		stmt := t033Statement(1, 2, "l", "r", k2.metadata(KeyStatusActive).PublicKey, RotationDispositionRetired)
		ev := rotationInputEvent(t, time.Unix(2, 0), buildRotationEvent(t, stmt, k1.signingKey().PrivateKey, k2.signingKey().PrivateKey))
		ev.Purpose = purpose
		mustAppend(t, mustNewAppender(t, &staticSigner{key: k1.signingKey()}), st, ev)
		v := mustNewVerifier(t, &mapResolver{keys: map[uint64]KeyMetadata{1: k1.metadata(KeyStatusRetired), 2: k2.metadata(KeyStatusActive)}})
		if _, err := v.Verify(ctx, st); (err == nil) != ok {
			t.Errorf("%s: %v", purpose, err)
		}
	}
}
