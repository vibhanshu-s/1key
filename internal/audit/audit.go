package audit

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"time"

	"1api.local/core/internal/store"
)

// KeyStatus is the lifecycle status of an audit signing key version.
type KeyStatus string

const (
	KeyStatusActive  KeyStatus = "active"
	KeyStatusRetired KeyStatus = "retired"
	KeyStatusRevoked KeyStatus = "revoked"
)

// SigningKey is the active audit signing key supplied by the key-custody
// implementation. The private key is used only inside the audit append path
// for Ed25519 signing and is never persisted, logged or placed in errors.
type SigningKey struct {
	KeyVersion uint64
	Algorithm  string
	PrivateKey ed25519.PrivateKey
}

// Signer gives the active signing key. A failure means the row, and the
// change it belongs to, is not written.
type Signer interface {
	ActiveSigningKey(ctx context.Context) (SigningKey, error)
}

// KeyMetadata is non-secret public audit key metadata supplied for
// verification. does not implement key custody or
// lineage trust.
type KeyMetadata struct {
	KeyVersion  uint64
	Algorithm   string
	PublicKey   ed25519.PublicKey
	RootLineage string
	Status      KeyStatus
}

// KeyResolver gives the public key of a key version, from trusted (derived)
// keys and never from the database alone.
type KeyResolver interface {
	ResolveKey(ctx context.Context, keyVersion uint64) (KeyMetadata, error)
}

// Event is the caller-supplied audit event metadata. Details must contain
// metadata only (no payloads/responses by default). Timestamp is
// normalized to canonical UTC RFC3339Nano on append; a zero timestamp is
// rejected (callers pass an authoritative time).
type Event struct {
	Timestamp time.Time
	EventType string
	Actor     string
	ScopeOrg  string
	Purpose   string
	Details   string
}

// Row is one hash-chained, signed audit log row.
type Row struct {
	Seq        uint64
	Timestamp  string
	EventType  string
	Actor      string
	ScopeOrg   string
	Purpose    string
	Details    string
	PrevHash   [32]byte
	RowHash    [32]byte
	SigAlg     string
	KeyVersion uint64
	Signature  []byte
}

var schemaStatements = []string{
	`CREATE TABLE IF NOT EXISTS audit_schema_meta (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		version INTEGER NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS audit_log (
		seq INTEGER PRIMARY KEY CHECK (seq >= 1),
		timestamp TEXT NOT NULL,
		event_type TEXT NOT NULL,
		actor TEXT NOT NULL,
		scope_org TEXT NOT NULL,
		purpose TEXT NOT NULL,
		details TEXT NOT NULL,
		prev_hash BLOB NOT NULL CHECK (length(prev_hash) = 32),
		row_hash BLOB NOT NULL UNIQUE CHECK (length(row_hash) = 32),
		sig_alg TEXT NOT NULL,
		key_version INTEGER NOT NULL CHECK (key_version >= 1),
		signature BLOB NOT NULL CHECK (length(signature) = 64)
	)`,
	// Defence in depth only: an attacker with file/SQL write access can drop
	// triggers; integrity relies on signatures, hash chain and anchors.
	`CREATE TRIGGER IF NOT EXISTS audit_log_no_update
	BEFORE UPDATE ON audit_log
	BEGIN
		SELECT RAISE(ABORT, 'audit_log is append-only');
	END`,
	`CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
	BEFORE DELETE ON audit_log
	BEGIN
		SELECT RAISE(ABORT, 'audit_log is append-only');
	END`,
	// Non-secret audit key metadata. These rows are a
	// cache for verification metadata, never a trust root on their own; private
	// and derived keys are never stored here.
	`CREATE TABLE IF NOT EXISTS audit_root_lineages (
		root_lineage TEXT PRIMARY KEY CHECK (length(root_lineage) > 0),
		status TEXT NOT NULL CHECK (status IN ('active','retired','revoked')),
		created_at TEXT NOT NULL,
		retired_at TEXT,
		revoked_at TEXT,
		reason TEXT NOT NULL
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS audit_root_lineages_single_active
	ON audit_root_lineages(status) WHERE status = 'active'`,
	`CREATE TABLE IF NOT EXISTS audit_keys (
		purpose TEXT NOT NULL,
		key_version INTEGER NOT NULL CHECK (key_version >= 1),
		algorithm_id TEXT NOT NULL,
		public_key BLOB NOT NULL,
		root_lineage TEXT NOT NULL,
		status TEXT NOT NULL CHECK (status IN ('active','retired','revoked')),
		created_at TEXT NOT NULL,
		retired_at TEXT,
		revoked_at TEXT,
		reason TEXT NOT NULL,
		provider_kind TEXT NOT NULL,
		protection_level TEXT NOT NULL,
		PRIMARY KEY (purpose, key_version)
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS audit_keys_single_active_per_purpose
	ON audit_keys(purpose) WHERE status = 'active'`,
}

// Migrate creates/validates the audit schema inside a store write transaction.
// It is idempotent for SchemaVersion and fails closed on an unknown version.
func Migrate(ctx context.Context, st *store.Store) error {
	if st == nil {
		return fmt.Errorf("%w: store is required", ErrInvalidInput)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var auditErr error
	err := st.WriteTx(ctx, func(tx *sql.Tx) error {
		for _, stmt := range schemaStatements {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return err
			}
		}
		var version int
		err := tx.QueryRowContext(ctx, `SELECT version FROM audit_schema_meta WHERE id = 1`).Scan(&version)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if _, err := tx.ExecContext(ctx, `INSERT INTO audit_schema_meta (id, version) VALUES (1, ?)`, SchemaVersion); err != nil {
				return err
			}
		case err != nil:
			return err
		default:
			if version != SchemaVersion {
				auditErr = fmt.Errorf("%w: found schema version %d", ErrSchemaUnsupported, version)
				return auditErr
			}
		}
		return nil
	})
	if auditErr != nil {
		return auditErr
	}
	return err
}

// Appender appends hash-chained audit rows using a T018-provided Signer.
type Appender struct {
	signer Signer
}

// NewAppender validates and creates an appender. A nil signer fails closed.
func NewAppender(signer Signer) (*Appender, error) {
	if signer == nil {
		return nil, fmt.Errorf("%w: signer is required", ErrInvalidInput)
	}
	return &Appender{signer: signer}, nil
}

func validateEventFields(ev Event, timestamp string) error {
	row := Row{
		Seq:       1,
		Timestamp: timestamp,
		EventType: ev.EventType,
		Actor:     ev.Actor,
		ScopeOrg:  ev.ScopeOrg,
		Purpose:   ev.Purpose,
		Details:   ev.Details,
	}
	return validateRowFields(row)
}

// AppendTx appends one audit row inside the caller's existing SQLite write
// transaction (same-transaction atomicity with the effect). It reads the current head (seq, row_hash), computes the row
// hash, signs with the active key and inserts the row. Any error means the
// caller must return the error so the whole transaction rolls back; the
// gateway/admin path then denies (fail closed).
func (a *Appender) AppendTx(ctx context.Context, tx *sql.Tx, ev Event) (Row, error) {
	if a == nil || a.signer == nil {
		return Row{}, fmt.Errorf("%w: appender is not initialized", ErrInvalidInput)
	}
	if tx == nil {
		return Row{}, fmt.Errorf("%w: nil transaction", ErrInvalidTransaction)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ev.Timestamp.IsZero() {
		return Row{}, fmt.Errorf("%w: timestamp is required", ErrInvalidEvent)
	}
	timestamp := ev.Timestamp.UTC().Format(time.RFC3339Nano)
	if err := validateEventFields(ev, timestamp); err != nil {
		return Row{}, err
	}

	var nextSeq uint64
	var prevHash [32]byte
	var lastSeq int64
	var lastHash []byte
	err := tx.QueryRowContext(ctx, `SELECT seq, row_hash FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&lastSeq, &lastHash)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		nextSeq = 1
		prevHash = GenesisHash
	case err != nil:
		return Row{}, err
	default:
		if lastSeq < 1 || lastSeq == math.MaxInt64 || len(lastHash) != 32 {
			return Row{}, fmt.Errorf("%w: invalid audit chain head", ErrTampered)
		}
		nextSeq = uint64(lastSeq) + 1
		copy(prevHash[:], lastHash)
	}

	key, err := a.signer.ActiveSigningKey(ctx)
	if err != nil {
		// Sanitized: never include signer/provider error text (may contain
		// canary/key material); only the typed fail-closed sentinel.
		return Row{}, fmt.Errorf("%w", ErrSignerUnavailable)
	}
	if key.Algorithm != AlgorithmEd25519 {
		return Row{}, fmt.Errorf("%w: signing key algorithm is not supported", ErrUnsupportedAlgorithm)
	}
	if key.KeyVersion == 0 || key.KeyVersion > math.MaxInt64 || len(key.PrivateKey) != ed25519.PrivateKeySize {
		return Row{}, fmt.Errorf("%w: signing key metadata is invalid", ErrInvalidSigningKey)
	}

	row := Row{
		Seq:        nextSeq,
		Timestamp:  timestamp,
		EventType:  ev.EventType,
		Actor:      ev.Actor,
		ScopeOrg:   ev.ScopeOrg,
		Purpose:    ev.Purpose,
		Details:    ev.Details,
		PrevHash:   prevHash,
		SigAlg:     AlgorithmEd25519,
		KeyVersion: key.KeyVersion,
	}
	row.RowHash, err = ComputeRowHash(row)
	if err != nil {
		return Row{}, err
	}
	msg, err := RowSigningMessage(row)
	if err != nil {
		return Row{}, err
	}
	row.Signature = ed25519.Sign(key.PrivateKey, msg)

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO audit_log
			(seq, timestamp, event_type, actor, scope_org, purpose, details, prev_hash, row_hash, sig_alg, key_version, signature)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		int64(row.Seq), row.Timestamp, row.EventType, row.Actor, row.ScopeOrg, row.Purpose, row.Details,
		row.PrevHash[:], row.RowHash[:], row.SigAlg, int64(row.KeyVersion), row.Signature,
	); err != nil {
		return Row{}, err
	}
	return row, nil
}

// Append runs AppendTx inside a store.WriteTx transaction. Audit errors keep
// their typed sentinels; store transaction/commit errors are returned as the
// store's fail-closed sentinels.
func (a *Appender) Append(ctx context.Context, st *store.Store, ev Event) (Row, error) {
	if st == nil {
		return Row{}, fmt.Errorf("%w: store is required", ErrInvalidInput)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var row Row
	var auditErr error
	err := st.WriteTx(ctx, func(tx *sql.Tx) error {
		r, e := a.AppendTx(ctx, tx, ev)
		if e != nil {
			auditErr = e
			return e
		}
		row = r
		return nil
	})
	if auditErr != nil {
		return Row{}, auditErr
	}
	if err != nil {
		return Row{}, err
	}
	return row, nil
}

// SchemaStatements returns the DDL of the audit tables and triggers.
func SchemaStatements() []string { return append([]string(nil), schemaStatements...) }
