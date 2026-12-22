package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"1api.local/core/internal/store"
)

// LineageStatus is the lifecycle status of an audit root lineage.
type LineageStatus string

const (
	LineageStatusActive  LineageStatus = "active"
	LineageStatusRetired LineageStatus = "retired"
	LineageStatusRevoked LineageStatus = "revoked"
)

// KeyCustodianConfig configures audit root and signing-key custody.
type KeyCustodianConfig struct {
	Store    *store.Store
	Provider RootProvider
}

// KeyCustodian holds the audit root while 1Key is open, and signs with the
// key derived from it. The keys are in memory only and are wiped on Close.
type KeyCustodian struct {
	st       *store.Store
	provider RootProvider
	info     ProviderInfo

	mu            sync.RWMutex
	closed        bool
	root          []byte
	activeLineage string
	activeKey     SigningKey
	activeMeta    KeyMetadata
	keys          map[uint64]KeyMetadata
	trusted       map[uint64]bool
	lineages      map[string]LineageStatus
}

type rootLineageDB struct {
	rootLineage string
	status      LineageStatus
	createdAt   string
	retiredAt   sql.NullString
	revokedAt   sql.NullString
	reason      string
}

type keyMetadataDB struct {
	purpose         string
	keyVersion      uint64
	algorithm       string
	publicKey       []byte
	rootLineage     string
	status          KeyStatus
	createdAt       string
	retiredAt       sql.NullString
	revokedAt       sql.NullString
	reason          string
	providerKind    string
	protectionLevel string
}

func readKeyMetadataTx(ctx context.Context, tx *sql.Tx) ([]rootLineageDB, []keyMetadataDB, error) {
	var lineages []rootLineageDB
	lq, err := tx.QueryContext(ctx,
		`SELECT root_lineage, status, created_at, retired_at, revoked_at, reason
		 FROM audit_root_lineages ORDER BY root_lineage ASC`)
	if err != nil {
		return nil, nil, err
	}
	for lq.Next() {
		var l rootLineageDB
		if err := lq.Scan(&l.rootLineage, &l.status, &l.createdAt, &l.retiredAt, &l.revokedAt, &l.reason); err != nil {
			_ = lq.Close()
			return nil, nil, err
		}
		lineages = append(lineages, l)
	}
	if err := lq.Err(); err != nil {
		_ = lq.Close()
		return nil, nil, err
	}
	if err := lq.Close(); err != nil {
		return nil, nil, err
	}

	var keys []keyMetadataDB
	kq, err := tx.QueryContext(ctx,
		`SELECT purpose, key_version, algorithm_id, public_key, root_lineage, status,
		        created_at, retired_at, revoked_at, reason, provider_kind, protection_level
		 FROM audit_keys ORDER BY purpose ASC, key_version ASC`)
	if err != nil {
		return nil, nil, err
	}
	for kq.Next() {
		var k keyMetadataDB
		var ver int64
		if err := kq.Scan(&k.purpose, &ver, &k.algorithm, &k.publicKey, &k.rootLineage, &k.status,
			&k.createdAt, &k.retiredAt, &k.revokedAt, &k.reason, &k.providerKind, &k.protectionLevel); err != nil {
			_ = kq.Close()
			return nil, nil, err
		}
		if ver < 1 {
			_ = kq.Close()
			return nil, nil, fmt.Errorf("%w: invalid key version", ErrKeyMetadataMismatch)
		}
		k.keyVersion = uint64(ver)
		keys = append(keys, k)
	}
	if err := kq.Err(); err != nil {
		_ = kq.Close()
		return nil, nil, err
	}
	if err := kq.Close(); err != nil {
		return nil, nil, err
	}
	return lineages, keys, nil
}

func readKeyMetadata(ctx context.Context, st *store.Store) ([]rootLineageDB, []keyMetadataDB, error) {
	var lineages []rootLineageDB
	var keys []keyMetadataDB
	var auditErr error
	err := st.WriteTx(ctx, func(tx *sql.Tx) error {
		l, k, e := readKeyMetadataTx(ctx, tx)
		if e != nil {
			if errors.Is(e, ErrKeyMetadataMismatch) {
				auditErr = e
			}
			return e
		}
		lineages, keys = l, k
		return nil
	})
	if auditErr != nil {
		return nil, nil, auditErr
	}
	return lineages, keys, err
}

func probeRootProvider(ctx context.Context, provider RootProvider) (ProviderInfo, error) {
	info, err := provider.Probe(ctx)
	if err != nil {
		return ProviderInfo{}, sanitizeProviderError(err)
	}
	if err := info.Validate(); err != nil {
		return ProviderInfo{}, err
	}
	return info, nil
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		zeroBytes(b)
		return nil, ErrKeyCustodyFailed
	}
	return b, nil
}

func newRootLineageID() (string, error) {
	b, err := randomBytes(16)
	if err != nil {
		return "", err
	}
	return "lineage-" + fmt.Sprintf("%x", b), nil
}

func nowTimestamp() string {
	return time.Now().UTC().Format(time.RFC3339Nano)
}

func copyKeyMetadata(md KeyMetadata) KeyMetadata {
	cp := md
	cp.PublicKey = append(ed25519.PublicKey(nil), md.PublicKey...)
	return cp
}

func copySigningKey(sk SigningKey) SigningKey {
	return SigningKey{
		KeyVersion: sk.KeyVersion,
		Algorithm:  sk.Algorithm,
		PrivateKey: append(ed25519.PrivateKey(nil), sk.PrivateKey...),
	}
}

// InitializeKeyCustodian initializes the audit ROOT item and the first signing
// key version (global version 1) on first run. It refuses to overwrite an
// existing provider item or existing key metadata (no silent re-initialization).
func InitializeKeyCustodian(ctx context.Context, cfg KeyCustodianConfig) (*KeyCustodian, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, ErrProviderUnavailable
	}
	if cfg.Store == nil || cfg.Provider == nil {
		return nil, fmt.Errorf("%w: store and provider are required", ErrInvalidInput)
	}
	info, err := probeRootProvider(ctx, cfg.Provider)
	if err != nil {
		return nil, err
	}
	if _, loadErr := cfg.Provider.LoadRoot(ctx); loadErr == nil {
		return nil, ErrRootAlreadyInitialized
	} else if !errors.Is(loadErr, ErrProviderNotFound) {
		return nil, sanitizeProviderError(loadErr)
	}
	lineages, keys, err := readKeyMetadata(ctx, cfg.Store)
	if err != nil {
		return nil, ErrKeyCustodyFailed
	}
	if len(lineages) != 0 || len(keys) != 0 {
		return nil, ErrRootAlreadyInitialized
	}

	root, err := randomBytes(RootKeySize)
	if err != nil {
		return nil, err
	}
	lineage, err := newRootLineageID()
	if err != nil {
		zeroBytes(root)
		return nil, err
	}
	if err := cfg.Provider.CreateRoot(ctx, RootRecord{RootLineage: lineage, Root: root}); err != nil {
		zeroBytes(root)
		return nil, sanitizeProviderError(err)
	}
	priv, err := DeriveSigningKey(root, 1)
	if err != nil {
		zeroBytes(root)
		return nil, ErrKeyCustodyFailed
	}
	pub := append(ed25519.PublicKey(nil), priv.Public().(ed25519.PublicKey)...)
	ts := nowTimestamp()
	var auditErr error
	err = cfg.Store.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO audit_root_lineages (root_lineage, status, created_at, reason) VALUES (?, ?, ?, ?)`,
			lineage, string(LineageStatusActive), ts, "initial"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO audit_keys
			 (purpose, key_version, algorithm_id, public_key, root_lineage, status, created_at, reason, provider_kind, protection_level)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			KeyPurposeSigning, int64(1), AlgorithmEd25519, pub, lineage, string(KeyStatusActive), ts, "initial",
			info.Kind.String(), info.ProtectionLevel); err != nil {
			return err
		}
		return nil
	})
	if auditErr != nil {
		zeroBytes(root)
		zeroBytes(priv)
		return nil, auditErr
	}
	if err != nil {
		zeroBytes(root)
		zeroBytes(priv)
		return nil, err
	}
	meta := KeyMetadata{
		KeyVersion:  1,
		Algorithm:   AlgorithmEd25519,
		PublicKey:   pub,
		RootLineage: lineage,
		Status:      KeyStatusActive,
	}
	cust := &KeyCustodian{
		st:            cfg.Store,
		provider:      cfg.Provider,
		info:          info,
		root:          root,
		activeLineage: lineage,
		activeKey:     SigningKey{KeyVersion: 1, Algorithm: AlgorithmEd25519, PrivateKey: priv},
		activeMeta:    meta,
		keys:          map[uint64]KeyMetadata{1: meta},
		trusted:       map[uint64]bool{1: true},
		lineages:      map[string]LineageStatus{lineage: LineageStatusActive},
	}
	return cust, nil
}

// OpenKeyCustodian loads the existing audit ROOT from the provider and
// validates DB key metadata against keys derived from the ROOT. It never
// creates a new ROOT or trusts DB-only public keys on failure.
func OpenKeyCustodian(ctx context.Context, cfg KeyCustodianConfig) (*KeyCustodian, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, ErrProviderUnavailable
	}
	if cfg.Store == nil || cfg.Provider == nil {
		return nil, fmt.Errorf("%w: store and provider are required", ErrInvalidInput)
	}
	info, err := probeRootProvider(ctx, cfg.Provider)
	if err != nil {
		return nil, err
	}
	rec, err := cfg.Provider.LoadRoot(ctx)
	if err != nil {
		sanitized := sanitizeProviderError(err)
		if errors.Is(sanitized, ErrProviderNotFound) {
			lineages, keys, dbErr := readKeyMetadata(ctx, cfg.Store)
			if dbErr != nil {
				return nil, ErrKeyCustodyFailed
			}
			if len(lineages) == 0 && len(keys) == 0 {
				return nil, ErrRootNotInitialized
			}
			return nil, ErrProviderNotFound
		}
		return nil, sanitized
	}
	if err := validateRootRecord(rec); err != nil {
		return nil, ErrProviderFailed
	}
	lineages, keys, err := readKeyMetadata(ctx, cfg.Store)
	if err != nil {
		return nil, ErrKeyCustodyFailed
	}
	return buildCustodian(cfg, info, rec, lineages, keys)
}

func buildCustodian(cfg KeyCustodianConfig, info ProviderInfo, rec RootRecord, lineages []rootLineageDB, keyRows []keyMetadataDB) (*KeyCustodian, error) {
	lineageStatuses := make(map[string]LineageStatus, len(lineages))
	activeLineages := 0
	for _, l := range lineages {
		if l.rootLineage == "" {
			return nil, ErrKeyMetadataMismatch
		}
		switch l.status {
		case LineageStatusActive, LineageStatusRetired, LineageStatusRevoked:
		default:
			return nil, ErrKeyMetadataMismatch
		}
		if _, dup := lineageStatuses[l.rootLineage]; dup {
			return nil, ErrKeyMetadataMismatch
		}
		lineageStatuses[l.rootLineage] = l.status
		if l.status == LineageStatusActive {
			activeLineages++
		}
	}
	if activeLineages != 1 {
		return nil, ErrKeyMetadataMismatch
	}
	var activeLineage string
	for lineage, status := range lineageStatuses {
		if status == LineageStatusActive {
			activeLineage = lineage
			break
		}
	}
	if activeLineage != rec.RootLineage {
		return nil, ErrLineageMismatch
	}

	rowsByVersion := make(map[uint64]keyMetadataDB, len(keyRows))
	keysByVersion := make(map[uint64]KeyMetadata, len(keyRows))
	trusted := make(map[uint64]bool, len(keyRows))
	activeKeyVersion := uint64(0)
	activeCount := 0
	for _, row := range keyRows {
		if err := validateKeyPurpose(row.purpose); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrKeyMetadataMismatch, err)
		}
		if row.keyVersion == 0 || row.algorithm != AlgorithmEd25519 || len(row.publicKey) != ed25519.PublicKeySize {
			return nil, ErrKeyMetadataMismatch
		}
		if _, ok := lineageStatuses[row.rootLineage]; !ok {
			return nil, ErrKeyMetadataMismatch
		}
		switch row.status {
		case KeyStatusActive, KeyStatusRetired, KeyStatusRevoked:
		default:
			return nil, ErrKeyMetadataMismatch
		}
		if row.rootLineage == activeLineage {
			// Active-lineage rows must match the currently selected provider
			// exactly (honest provider kind/protection label).
			if row.providerKind != info.Kind.String() || row.protectionLevel != info.ProtectionLevel {
				return nil, ErrKeyMetadataMismatch
			}
		} else {
			// Historical-lineage rows retain the honest provider metadata of
			// the provider that created them (e.g. after an approved provider
			// change). They are not compared for equality with the current
			// provider, but must be a well-formed honest provider kind/label
			// pair; anything else fails closed.
			historical := ProviderInfo{
				Kind:            ProviderKind(row.providerKind),
				ProtectionLevel: row.protectionLevel,
			}
			if err := historical.Validate(); err != nil {
				return nil, ErrKeyMetadataMismatch
			}
		}
		if _, dup := rowsByVersion[row.keyVersion]; dup {
			return nil, ErrKeyMetadataMismatch
		}
		rowsByVersion[row.keyVersion] = row
		md := KeyMetadata{
			KeyVersion:  row.keyVersion,
			Algorithm:   row.algorithm,
			PublicKey:   append(ed25519.PublicKey(nil), row.publicKey...),
			RootLineage: row.rootLineage,
			Status:      row.status,
		}
		keysByVersion[row.keyVersion] = md
		if row.rootLineage == activeLineage {
			priv, err := DeriveSigningKey(rec.Root, row.keyVersion)
			if err != nil {
				return nil, ErrKeyMetadataMismatch
			}
			derivedPub := priv.Public().(ed25519.PublicKey)
			if !bytes.Equal(derivedPub, row.publicKey) {
				zeroBytes(priv)
				return nil, ErrKeyMetadataMismatch
			}
			trusted[row.keyVersion] = true
			zeroBytes(priv)
		}
		if row.status == KeyStatusActive {
			if row.rootLineage != activeLineage {
				return nil, ErrKeyMetadataMismatch
			}
			activeCount++
			activeKeyVersion = row.keyVersion
		}
	}
	if activeCount != 1 || activeKeyVersion == 0 {
		return nil, ErrKeyMetadataMismatch
	}
	activePriv, err := DeriveSigningKey(rec.Root, activeKeyVersion)
	if err != nil {
		return nil, ErrKeyMetadataMismatch
	}
	activePub := activePriv.Public().(ed25519.PublicKey)
	if !bytes.Equal(activePub, rowsByVersion[activeKeyVersion].publicKey) {
		zeroBytes(activePriv)
		return nil, ErrKeyMetadataMismatch
	}
	activeMeta := keysByVersion[activeKeyVersion]

	root := append([]byte(nil), rec.Root...)
	cust := &KeyCustodian{
		st:            cfg.Store,
		provider:      cfg.Provider,
		info:          info,
		root:          root,
		activeLineage: activeLineage,
		activeKey:     SigningKey{KeyVersion: activeKeyVersion, Algorithm: AlgorithmEd25519, PrivateKey: activePriv},
		activeMeta:    activeMeta,
		keys:          keysByVersion,
		trusted:       trusted,
		lineages:      lineageStatuses,
	}
	return cust, nil
}

// ProviderInfo returns the probed provider kind and honest protection label.
func (c *KeyCustodian) ProviderInfo() ProviderInfo {
	if c == nil {
		return ProviderInfo{}
	}
	return c.info
}

// RootLineage returns the active root lineage identifier (non-secret).
func (c *KeyCustodian) RootLineage() string {
	if c == nil {
		return ""
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.activeLineage
}

// ActiveSigningKey returns a copy of the active signing key from in-memory
// state without opening any store transaction (Signer implementation).
func (c *KeyCustodian) ActiveSigningKey(ctx context.Context) (SigningKey, error) {
	if c == nil {
		return SigningKey{}, ErrKeyCustodyFailed
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return SigningKey{}, fmt.Errorf("%w: %w", ErrKeyCustodyFailed, err)
		}
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.closed || len(c.root) == 0 || c.activeKey.KeyVersion == 0 || len(c.activeKey.PrivateKey) != ed25519.PrivateKeySize {
		return SigningKey{}, ErrKeyCustodyFailed
	}
	return copySigningKey(c.activeKey), nil
}

// ResolveKey resolves trusted public key metadata by key version from
// in-memory state without opening any store transaction (KeyResolver
// implementation). Only keys derived from the current root are trusted; a
// database row alone never establishes trust.
func (c *KeyCustodian) ResolveKey(ctx context.Context, keyVersion uint64) (KeyMetadata, error) {
	if c == nil {
		return KeyMetadata{}, ErrKeyUnavailable
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return KeyMetadata{}, fmt.Errorf("%w: %w", ErrKeyUnavailable, err)
		}
	}
	if keyVersion == 0 {
		return KeyMetadata{}, ErrKeyMetadata
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.closed {
		return KeyMetadata{}, ErrKeyUnavailable
	}
	md, ok := c.keys[keyVersion]
	if !ok || !c.trusted[keyVersion] {
		return KeyMetadata{}, ErrKeyUnavailable
	}
	return copyKeyMetadata(md), nil
}

// ActiveKeyMetadata returns the active key's public metadata.
func (c *KeyCustodian) ActiveKeyMetadata(ctx context.Context) (KeyMetadata, error) {
	if c == nil {
		return KeyMetadata{}, ErrKeyCustodyFailed
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return KeyMetadata{}, fmt.Errorf("%w: %w", ErrKeyCustodyFailed, err)
		}
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.closed || c.activeMeta.KeyVersion == 0 {
		return KeyMetadata{}, ErrKeyCustodyFailed
	}
	return copyKeyMetadata(c.activeMeta), nil
}

// Close zeroizes in-memory ROOT and derived signing key material best effort.
func (c *KeyCustodian) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	zeroBytes(c.root)
	c.root = nil
	zeroBytes(c.activeKey.PrivateKey)
	c.activeKey = SigningKey{}
	c.closed = true
	c.mu.Unlock()
	return nil
}
