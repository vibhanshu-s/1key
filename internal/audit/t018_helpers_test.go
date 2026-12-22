package audit

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"1api.local/core/internal/store"
)

// t018FakeRootProvider is a test double for the ADR-007 audit ROOT provider
// contract. It supports error injection with canary text to prove custodian
// error sanitization; it is test-only and never shipped in product code.
type t018FakeRootProvider struct {
	mu         sync.Mutex
	info       ProviderInfo
	rec        RootRecord
	exists     bool
	probeErr   error
	createErr  error
	loadErr    error
	replaceErr error

	probeCalls   int
	createCalls  int
	loadCalls    int
	replaceCalls int
}

func t018NewFakeProvider() *t018FakeRootProvider {
	return &t018FakeRootProvider{
		info: ProviderInfo{Kind: ProviderKindOSStore, ProtectionLevel: ProtectionLevelOSStore},
	}
}

func (p *t018FakeRootProvider) Probe(ctx context.Context) (ProviderInfo, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.probeCalls++
	if err := ctx.Err(); err != nil {
		return ProviderInfo{}, fmt.Errorf("%w: %w", ErrProviderUnavailable, err)
	}
	if p.probeErr != nil {
		return ProviderInfo{}, p.probeErr
	}
	return p.info, nil
}

func (p *t018FakeRootProvider) CreateRoot(ctx context.Context, rec RootRecord) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.createCalls++
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", ErrProviderUnavailable, err)
	}
	if p.createErr != nil {
		return p.createErr
	}
	if p.exists {
		return ErrRootItemExists
	}
	p.rec = RootRecord{RootLineage: rec.RootLineage, Root: append([]byte(nil), rec.Root...)}
	p.exists = true
	return nil
}

func (p *t018FakeRootProvider) LoadRoot(ctx context.Context) (RootRecord, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.loadCalls++
	if err := ctx.Err(); err != nil {
		return RootRecord{}, fmt.Errorf("%w: %w", ErrProviderUnavailable, err)
	}
	if p.loadErr != nil {
		return RootRecord{}, p.loadErr
	}
	if !p.exists {
		return RootRecord{}, ErrProviderNotFound
	}
	return RootRecord{RootLineage: p.rec.RootLineage, Root: append([]byte(nil), p.rec.Root...)}, nil
}

func (p *t018FakeRootProvider) ReplaceRoot(ctx context.Context, rec RootRecord) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.replaceCalls++
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", ErrProviderUnavailable, err)
	}
	if p.replaceErr != nil {
		return p.replaceErr
	}
	p.rec = RootRecord{RootLineage: rec.RootLineage, Root: append([]byte(nil), rec.Root...)}
	p.exists = true
	return nil
}

// t018TestKDF is a deterministic, non-cryptographic test-only KDF used by
// in-package wrapped-ROOT format/tamper tests via the unexported
// newPassphraseRootProviderWithKDF hook. Production PassphraseKDF is
// Argon2idKDF (golang.org/x/crypto/argon2); this test type is not exposed as a
// production fallback.
type t018TestKDF struct {
	alg      string
	version  uint32
	err      error
	fixedKey []byte
}

func (k t018TestKDF) Algorithm() string {
	if k.alg != "" {
		return k.alg
	}
	return Argon2idAlgorithm
}

func (k t018TestKDF) Version() uint32 {
	if k.version != 0 {
		return k.version
	}
	return Argon2idVersionValue
}

func (k t018TestKDF) DeriveKey(passphrase, salt []byte, params Argon2idParams) ([]byte, error) {
	if k.err != nil {
		return nil, k.err
	}
	if len(k.fixedKey) == 32 {
		return append([]byte(nil), k.fixedKey...), nil
	}
	h := sha256.New()
	h.Write([]byte("t018-test-kdf-not-for-production"))
	h.Write(passphrase)
	h.Write(salt)
	var buf [9]byte
	binary.BigEndian.PutUint32(buf[0:4], params.MemoryKiB)
	binary.BigEndian.PutUint32(buf[4:8], params.Time)
	buf[8] = params.Parallelism
	h.Write(buf[:])
	return h.Sum(nil), nil
}

type t018KeyRow struct {
	Purpose         string
	KeyVersion      uint64
	AlgorithmID     string
	PublicKey       []byte
	RootLineage     string
	Status          KeyStatus
	CreatedAt       string
	RetiredAt       sql.NullString
	RevokedAt       sql.NullString
	Reason          string
	ProviderKind    string
	ProtectionLevel string
}

func t018ReadKeyRows(t *testing.T, st *store.Store) []t018KeyRow {
	t.Helper()
	var rows []t018KeyRow
	err := st.WriteTx(context.Background(), func(tx *sql.Tx) error {
		q, err := tx.QueryContext(context.Background(),
			`SELECT purpose, key_version, algorithm_id, public_key, root_lineage, status,
			        created_at, retired_at, revoked_at, reason, provider_kind, protection_level
			 FROM audit_keys ORDER BY purpose ASC, key_version ASC`)
		if err != nil {
			return err
		}
		defer q.Close()
		for q.Next() {
			var r t018KeyRow
			var ver int64
			if err := q.Scan(&r.Purpose, &ver, &r.AlgorithmID, &r.PublicKey, &r.RootLineage, &r.Status,
				&r.CreatedAt, &r.RetiredAt, &r.RevokedAt, &r.Reason, &r.ProviderKind, &r.ProtectionLevel); err != nil {
				return err
			}
			if ver < 1 {
				return fmt.Errorf("invalid key version %d", ver)
			}
			r.KeyVersion = uint64(ver)
			rows = append(rows, r)
		}
		return q.Err()
	})
	if err != nil {
		t.Fatalf("read audit_keys: %v", err)
	}
	return rows
}

type t018LineageRow struct {
	RootLineage string
	Status      LineageStatus
	CreatedAt   string
	RetiredAt   sql.NullString
	RevokedAt   sql.NullString
	Reason      string
}

func t018ReadLineageRows(t *testing.T, st *store.Store) []t018LineageRow {
	t.Helper()
	var rows []t018LineageRow
	err := st.WriteTx(context.Background(), func(tx *sql.Tx) error {
		q, err := tx.QueryContext(context.Background(),
			`SELECT root_lineage, status, created_at, retired_at, revoked_at, reason
			 FROM audit_root_lineages ORDER BY root_lineage ASC`)
		if err != nil {
			return err
		}
		defer q.Close()
		for q.Next() {
			var r t018LineageRow
			if err := q.Scan(&r.RootLineage, &r.Status, &r.CreatedAt, &r.RetiredAt, &r.RevokedAt, &r.Reason); err != nil {
				return err
			}
			rows = append(rows, r)
		}
		return q.Err()
	})
	if err != nil {
		t.Fatalf("read audit_root_lineages: %v", err)
	}
	return rows
}

func t018ErrIsAny(err error, targets ...error) bool {
	for _, target := range targets {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

func t018FixedEvent(ts time.Time, eventType, actor, details string) Event {
	return Event{
		Timestamp: ts,
		EventType: eventType,
		Actor:     actor,
		ScopeOrg:  "org-1",
		Purpose:   "t018-test",
		Details:   details,
	}
}
