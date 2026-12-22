package audit

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"1api.local/core/internal/store"
)

type staticSigner struct {
	key SigningKey
	err error
}

func (s *staticSigner) ActiveSigningKey(context.Context) (SigningKey, error) {
	if s.err != nil {
		return SigningKey{}, s.err
	}
	return s.key, nil
}

type mapResolver struct {
	keys   map[uint64]KeyMetadata
	err    error
	errFor map[uint64]error
}

func (r *mapResolver) ResolveKey(_ context.Context, version uint64) (KeyMetadata, error) {
	if r.err != nil {
		return KeyMetadata{}, r.err
	}
	if e, ok := r.errFor[version]; ok && e != nil {
		return KeyMetadata{}, e
	}
	md, ok := r.keys[version]
	if !ok {
		return KeyMetadata{}, ErrKeyUnavailable
	}
	return md, nil
}

type testKey struct {
	version uint64
	priv    ed25519.PrivateKey
	pub     ed25519.PublicKey
	lineage string
}

func newTestKey(t *testing.T, version uint64, lineage string) testKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	if lineage == "" {
		lineage = "lineage-1"
	}
	return testKey{version: version, priv: priv, pub: pub, lineage: lineage}
}

func (k testKey) signingKey() SigningKey {
	return SigningKey{KeyVersion: k.version, Algorithm: AlgorithmEd25519, PrivateKey: k.priv}
}

func (k testKey) metadata(status KeyStatus) KeyMetadata {
	return KeyMetadata{
		KeyVersion:  k.version,
		Algorithm:   AlgorithmEd25519,
		PublicKey:   k.pub,
		RootLineage: k.lineage,
		Status:      status,
	}
}

func storeInitForTest(t *testing.T, path string) {
	t.Helper()
	if err := store.Init(context.Background(), store.Config{Path: path, BusyTimeout: 500 * time.Millisecond}); err != nil {
		t.Fatalf("store.Init: %v", err)
	}
}

func storeOpenForTest(t *testing.T, path string) (*store.Store, error) {
	t.Helper()
	return store.Open(context.Background(), store.Config{Path: path, BusyTimeout: 500 * time.Millisecond})
}

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "1api.db")
	storeInitForTest(t, path)
	st, err := storeOpenForTest(t, path)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("store.Close: %v", err)
		}
	})
	return st
}

func migratedStore(t *testing.T) *store.Store {
	t.Helper()
	st := openTestStore(t)
	if err := Migrate(context.Background(), st); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return st
}

func mustNewAppender(t *testing.T, signer Signer) *Appender {
	t.Helper()
	a, err := NewAppender(signer)
	if err != nil {
		t.Fatalf("NewAppender: %v", err)
	}
	return a
}

func mustNewVerifier(t *testing.T, keys KeyResolver) *Verifier {
	t.Helper()
	v, err := NewVerifier(keys)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return v
}

func testEvent(ts time.Time, eventType, actor, details string) Event {
	return Event{
		Timestamp: ts,
		EventType: eventType,
		Actor:     actor,
		ScopeOrg:  "org-1",
		Purpose:   "test",
		Details:   details,
	}
}

func mustAppend(t *testing.T, a *Appender, st *store.Store, ev Event) Row {
	t.Helper()
	row, err := a.Append(context.Background(), st, ev)
	if err != nil {
		t.Fatalf("Append(%s): %v", ev.EventType, err)
	}
	return row
}

func execSQL(t *testing.T, st *store.Store, query string, args ...any) {
	t.Helper()
	err := st.WriteTx(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(context.Background(), query, args...)
		return err
	})
	if err != nil {
		t.Fatalf("exec %q: %v", query, err)
	}
}

func queryCount(t *testing.T, st *store.Store, table string) int {
	t.Helper()
	var n int
	err := st.WriteTx(context.Background(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM "+table).Scan(&n)
	})
	if err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

func readRows(t *testing.T, st *store.Store) []Row {
	t.Helper()
	var rows []Row
	err := st.WriteTx(context.Background(), func(tx *sql.Tx) error {
		q, err := tx.QueryContext(context.Background(),
			`SELECT seq, timestamp, event_type, actor, scope_org, purpose, details, prev_hash, row_hash, sig_alg, key_version, signature
			 FROM audit_log ORDER BY seq ASC`)
		if err != nil {
			return err
		}
		defer q.Close()
		for q.Next() {
			var r Row
			var seq, keyVersion int64
			var prev, hash, sig []byte
			if err := q.Scan(&seq, &r.Timestamp, &r.EventType, &r.Actor, &r.ScopeOrg, &r.Purpose, &r.Details, &prev, &hash, &r.SigAlg, &keyVersion, &sig); err != nil {
				return err
			}
			if seq < 1 || keyVersion < 1 || len(prev) != 32 || len(hash) != 32 {
				return errUnexpectedRowShape
			}
			r.Seq = uint64(seq)
			r.KeyVersion = uint64(keyVersion)
			r.Signature = sig
			copy(r.PrevHash[:], prev)
			copy(r.RowHash[:], hash)
			rows = append(rows, r)
		}
		return q.Err()
	})
	if err != nil {
		t.Fatalf("readRows: %v", err)
	}
	return rows
}

var errUnexpectedRowShape = &testError{"unexpected stored row shape"}

type testError struct{ msg string }

func (e *testError) Error() string { return e.msg }

// dropAuditWriteProtection removes any triggers protecting audit_log,
// simulating an attacker with direct file/SQL write access bypassing the
// defence-in-depth triggers (drivers are still append-only by API).
func dropAuditWriteProtection(t *testing.T, st *store.Store) {
	t.Helper()
	var names []string
	err := st.WriteTx(context.Background(), func(tx *sql.Tx) error {
		q, err := tx.QueryContext(context.Background(),
			`SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'audit_log'`)
		if err != nil {
			return err
		}
		defer q.Close()
		for q.Next() {
			var name string
			if err := q.Scan(&name); err != nil {
				return err
			}
			names = append(names, name)
		}
		return q.Err()
	})
	if err != nil {
		t.Fatalf("list triggers: %v", err)
	}
	for _, name := range names {
		execSQL(t, st, `DROP TRIGGER "`+name+`"`)
	}
}

func buildRotationEvent(t *testing.T, stmt RotationStatement, oldPriv, newPriv ed25519.PrivateKey) RotationEvent {
	t.Helper()
	msg, err := RotationSigningMessage(stmt)
	if err != nil {
		t.Fatalf("RotationSigningMessage: %v", err)
	}
	return RotationEvent{
		Statement:    stmt,
		OldSignature: ed25519.Sign(oldPriv, msg),
		NewSignature: ed25519.Sign(newPriv, msg),
	}
}

func rotationInputEvent(t *testing.T, ts time.Time, ev RotationEvent) Event {
	t.Helper()
	details, err := EncodeRotationEvent(ev)
	if err != nil {
		t.Fatalf("EncodeRotationEvent: %v", err)
	}
	return Event{
		Timestamp: ts,
		EventType: EventKeyRotation,
		Actor:     "admin",
		ScopeOrg:  "org-1",
		Purpose:   "audit-key-rotation",
		Details:   details,
	}
}
