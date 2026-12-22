package onekey

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"strings"

	"1api.local/core/internal/audit"
	"1api.local/core/internal/gateway"
	"1api.local/core/internal/store"
	"1api.local/core/internal/vault"
)

// sealedRecord is, computed here and never read back, exactly what a key must
// be encrypted with to be used as this name, provider, address and auth
// style. The vault authenticates it (AES-GCM associated data), so nothing a
// changed database says can make another combination match.
func sealedRecord(name, provider, host, auth string) (vault.ProviderRecord, error) {
	if spec, ok := builtinSpecs[provider]; ok {
		if !strings.EqualFold(spec.Host, host) || spec.Auth != auth {
			return vault.ProviderRecord{}, ErrKeyTampered
		}
	} else if provider != "custom" {
		return vault.ProviderRecord{}, ErrKeyTampered
	}
	return vault.ProviderRecord{
		ProviderID: vaultProviderID(name), ProviderName: provider, AdapterID: provider,
		BaseURL: "https://" + host, AuthScheme: auth, MetadataJSON: `{"onekey":1}`,
	}, nil
}

func vaultProviderID(name string) string { return "1k-" + strings.ToLower(name) }

// openKey decrypts key name for one use and proves it belongs to the address
// returned with it. still is re-checked inside the decrypt transaction.
// Caller holds s.mu.
func (s *Service) openKey(ctx context.Context, u *unlocked, name string, details map[string]any, still func() bool) (KeyInfo, *vault.CredentialUse, error) {
	k, found, err := s.loadKeyRow(ctx, name)
	if err != nil {
		return KeyInfo{}, nil, gateway.ErrUnavailable
	}
	if !found || k.Status != "active" {
		return KeyInfo{}, nil, gateway.ErrRevoked
	}
	want, err := sealedRecord(name, k.Provider, k.UpstreamHost, k.AuthStyle)
	if err != nil {
		return KeyInfo{}, nil, gateway.ErrUnavailable
	}
	stale := false
	outcome, use, err := u.core.DecryptForUse(ctx, vault.DecryptRequest{
		Actor: actorLocal, Purpose: purposeOne, ScopeOrg: vault.ScopeOrgLocal, CredentialID: k.credentialID,
	}, func(ctx context.Context, tx *sql.Tx) error {
		var st string
		if err := tx.QueryRowContext(ctx, `SELECT status FROM onekey_keys WHERE name = ?`, name).Scan(&st); err != nil || st != "active" || !still() {
			stale = true
			return errStale
		}
		details["key"], details["host"] = name, k.UpstreamHost
		return appendAuditTx(ctx, tx, u.app, s.now, "onekey.key_used", details)
	})
	if err != nil {
		if stale || outcome.ReasonCode == vault.ReasonCredentialRevoked {
			return KeyInfo{}, nil, gateway.ErrRevoked
		}
		return KeyInfo{}, nil, gateway.ErrUnavailable
	}
	if !use.SealedFor(want) {
		use.Release()
		return KeyInfo{}, nil, gateway.ErrUnavailable
	}
	return k.KeyInfo, use, nil
}

// ErrDatabaseChanged: 1key.db holds rules 1Key did not create.
var ErrDatabaseChanged = errors.New("another program has changed the structure of 1Key's database, so 1Key stopped. Delete your keys at their providers, then set up 1Key again in a new folder")

// sealUp is the last step of every change to keys: it destroys dead keys and
// then checks the database's structure. Nothing may run after it in the same
// transaction, so no hidden rule can undo it.
func (s *Service) sealUp(ctx context.Context, tx *sql.Tx, deadProvider string) error {
	if err := vault.DestroyDeadSecretsTx(ctx, tx, deadProvider, s.now()); err != nil {
		return err
	}
	return checkDatabaseRules(ctx, tx)
}

// checkDatabaseRules requires exactly 1Key's own triggers and no views: an
// extra one could make a statement 1Key runs do something else. Everything
// that is not plainly a table or index counts as a rule, whatever its type
// column says. sqlite_schema is reserved, so it cannot itself be shadowed.
func checkDatabaseRules(ctx context.Context, tx *sql.Tx) error {
	missing := map[string]bool{}
	for _, st := range append(store.SchemaStatements(), audit.SchemaStatements()...) {
		if q := normalSQL(st); strings.HasPrefix(q, "CREATE TRIGGER ") {
			missing[q] = true
		}
	}
	known := maps.Clone(missing)
	rows, err := tx.QueryContext(ctx, `SELECT COALESCE(type,''), COALESCE(sql,'') FROM sqlite_schema`)
	if err != nil {
		return ErrDatabaseChanged
	}
	defer rows.Close()
	for rows.Next() {
		var kind, q string
		if err := rows.Scan(&kind, &q); err != nil {
			return err
		}
		q = normalSQL(q)
		switch {
		case kind == "table" && strings.HasPrefix(q, "CREATE TABLE "),
			kind == "index" && (q == "" || strings.HasPrefix(q, "CREATE INDEX ") || strings.HasPrefix(q, "CREATE UNIQUE INDEX ")):
		case kind == "trigger" && known[q]:
			delete(missing, q)
		default:
			return ErrDatabaseChanged
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(missing) > 0 {
		return ErrDatabaseChanged
	}
	return nil
}

func normalSQL(q string) string {
	return strings.Replace(strings.Join(strings.Fields(q), " "), " IF NOT EXISTS ", " ", 1)
}
