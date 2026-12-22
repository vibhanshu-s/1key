package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestT018InitializeCustodianMetadataAndSigningIntegration(t *testing.T) {
	st := migratedStore(t)
	provider := t018NewFakeProvider()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cust, err := InitializeKeyCustodian(ctx, KeyCustodianConfig{Store: st, Provider: provider})
	if err != nil {
		t.Fatalf("InitializeKeyCustodian: %v", err)
	}
	defer cust.Close()

	if !provider.exists || provider.createCalls != 1 {
		t.Fatalf("provider state exists=%v createCalls=%d", provider.exists, provider.createCalls)
	}
	if provider.rec.RootLineage == "" {
		t.Fatal("provider root lineage is empty")
	}
	if len(provider.rec.Root) != RootKeySize {
		t.Fatalf("provider root length = %d, want %d", len(provider.rec.Root), RootKeySize)
	}
	root := append([]byte(nil), provider.rec.Root...)
	seed, err := DeriveSigningSeed(root, 1)
	if err != nil {
		t.Fatalf("DeriveSigningSeed: %v", err)
	}
	wantPriv := ed25519.NewKeyFromSeed(seed)
	wantPub := wantPriv.Public().(ed25519.PublicKey)

	lineages := t018ReadLineageRows(t, st)
	if len(lineages) != 1 || lineages[0].Status != LineageStatusActive || lineages[0].RootLineage != provider.rec.RootLineage {
		t.Fatalf("lineages = %+v", lineages)
	}
	if _, err := time.Parse(time.RFC3339Nano, lineages[0].CreatedAt); err != nil {
		t.Errorf("lineage created_at invalid: %v", err)
	}
	keys := t018ReadKeyRows(t, st)
	if len(keys) != 1 {
		t.Fatalf("keys = %+v", keys)
	}
	k := keys[0]
	if k.Purpose != KeyPurposeSigning || k.KeyVersion != 1 || k.AlgorithmID != AlgorithmEd25519 ||
		k.RootLineage != provider.rec.RootLineage || k.Status != KeyStatusActive {
		t.Errorf("key row = %+v", k)
	}
	if !bytes.Equal(k.PublicKey, wantPub) {
		t.Errorf("stored public key does not match ROOT HKDF derivation")
	}
	if k.ProviderKind != string(ProviderKindOSStore) || k.ProtectionLevel != ProtectionLevelOSStore {
		t.Errorf("provider metadata = %s/%s", k.ProviderKind, k.ProtectionLevel)
	}
	if len(k.PublicKey) != ed25519.PublicKeySize {
		t.Errorf("stored public key length = %d", len(k.PublicKey))
	}
	if got := queryCount(t, st, "audit_log"); got != 0 {
		t.Errorf("audit_log rows after initialize = %d, want 0", got)
	}
	if got := queryCount(t, st, "audit_keys"); got != 1 {
		t.Errorf("audit_keys rows = %d", got)
	}

	if info := cust.ProviderInfo(); info.Kind != ProviderKindOSStore || info.ProtectionLevel != ProtectionLevelOSStore {
		t.Errorf("ProviderInfo() = %+v", info)
	}
	if cust.RootLineage() != provider.rec.RootLineage {
		t.Errorf("RootLineage() mismatch")
	}

	sk, err := cust.ActiveSigningKey(ctx)
	if err != nil {
		t.Fatalf("ActiveSigningKey: %v", err)
	}
	if sk.KeyVersion != 1 || sk.Algorithm != AlgorithmEd25519 || len(sk.PrivateKey) != ed25519.PrivateKeySize {
		t.Errorf("ActiveSigningKey = version %d alg %q len %d", sk.KeyVersion, sk.Algorithm, len(sk.PrivateKey))
	}
	if !bytes.Equal(sk.PrivateKey, wantPriv) {
		t.Errorf("active signing key does not match ROOT-derived key")
	}
	md, err := cust.ActiveKeyMetadata(ctx)
	if err != nil {
		t.Fatalf("ActiveKeyMetadata: %v", err)
	}
	if md.KeyVersion != 1 || md.Algorithm != AlgorithmEd25519 || md.RootLineage != provider.rec.RootLineage ||
		md.Status != KeyStatusActive || !bytes.Equal(md.PublicKey, wantPub) {
		t.Errorf("ActiveKeyMetadata = %+v", md)
	}
	resolved, err := cust.ResolveKey(ctx, 1)
	if err != nil || resolved.KeyVersion != 1 || !bytes.Equal(resolved.PublicKey, wantPub) {
		t.Errorf("ResolveKey(1) = %+v err=%v", resolved, err)
	}
	if _, err := cust.ResolveKey(ctx, 2); !errors.Is(err, ErrKeyUnavailable) {
		t.Errorf("ResolveKey(2) error = %v, want ErrKeyUnavailable", err)
	}
	if _, err := cust.ResolveKey(ctx, 0); err == nil {
		t.Errorf("ResolveKey(0) accepted")
	}

	// Signer + KeyResolver integration with T017, bounded by a context timeout
	// to catch any nested-store deadlock.
	appender := mustNewAppender(t, cust)
	base := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	row1, err := appender.Append(ctx, st, t018FixedEvent(base, "first", "actor", "{}"))
	if err != nil {
		t.Fatalf("Append with custodian signer: %v", err)
	}
	if row1.KeyVersion != 1 || row1.SigAlg != AlgorithmEd25519 {
		t.Errorf("row1 signature metadata = %d/%s", row1.KeyVersion, row1.SigAlg)
	}
	verifier := mustNewVerifier(t, cust)
	report, err := verifier.Verify(ctx, st)
	if err != nil {
		t.Fatalf("Verify with custodian resolver: %v", err)
	}
	if report.Rows != 1 || report.HeadSeq != 1 {
		t.Errorf("verify report = %+v", report)
	}

	// Initialize must never silently overwrite an existing audit root.
	if _, err := InitializeKeyCustodian(ctx, KeyCustodianConfig{Store: st, Provider: provider}); !errors.Is(err, ErrRootAlreadyInitialized) {
		t.Errorf("second Initialize error = %v, want ErrRootAlreadyInitialized", err)
	}
	if provider.createCalls != 1 {
		t.Errorf("second Initialize called CreateRoot again (%d calls)", provider.createCalls)
	}
	if len(t018ReadLineageRows(t, st)) != 1 || len(t018ReadKeyRows(t, st)) != 1 || queryCount(t, st, "audit_log") != 1 {
		t.Errorf("second Initialize mutated state")
	}

	// Close prevents further key access.
	if err := cust.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := cust.ActiveSigningKey(ctx); err == nil {
		t.Errorf("ActiveSigningKey succeeded after Close")
	}
	if _, err := cust.ResolveKey(ctx, 1); err == nil {
		t.Errorf("ResolveKey succeeded after Close")
	}

	// Reopen from the same provider/DB works and preserves verification.
	reopened, err := OpenKeyCustodian(ctx, KeyCustodianConfig{Store: st, Provider: provider})
	if err != nil {
		t.Fatalf("OpenKeyCustodian: %v", err)
	}
	defer reopened.Close()
	row2, err := mustNewAppender(t, reopened).Append(ctx, st, t018FixedEvent(base.Add(time.Second), "second", "actor", "{}"))
	if err != nil {
		t.Fatalf("Append after reopen: %v", err)
	}
	if row2.KeyVersion != 1 {
		t.Errorf("row2 key version = %d", row2.KeyVersion)
	}
	report, err = mustNewVerifier(t, reopened).Verify(ctx, st)
	if err != nil || report.Rows != 2 || report.HeadSeq != 2 {
		t.Errorf("verify after reopen = %+v err=%v", report, err)
	}
}

func TestT018OpenCustodianFailClosedProviderAndMetadataErrors(t *testing.T) {
	ctx := context.Background()
	st := migratedStore(t)
	provider := t018NewFakeProvider()
	cust, err := InitializeKeyCustodian(ctx, KeyCustodianConfig{Store: st, Provider: provider})
	if err != nil {
		t.Fatalf("InitializeKeyCustodian: %v", err)
	}
	if err := cust.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	rootSnapshot := append([]byte(nil), provider.rec.Root...)
	lineage := provider.rec.RootLineage

	// Empty DB with no provider item must fail closed as not initialized.
	emptyStore := migratedStore(t)
	emptyProvider := t018NewFakeProvider()
	if _, err := OpenKeyCustodian(ctx, KeyCustodianConfig{Store: emptyStore, Provider: emptyProvider}); !errors.Is(err, ErrRootNotInitialized) {
		t.Errorf("Open empty uninitialized error = %v, want ErrRootNotInitialized", err)
	}

	// Provider errors map to sanitized typed fail-closed errors.
	providerCases := []struct {
		name string
		err  error
		want error
	}{
		{"unavailable", ErrProviderUnavailable, ErrProviderUnavailable},
		{"locked", ErrProviderLocked, ErrProviderLocked},
		{"denied", ErrProviderDenied, ErrProviderDenied},
		{"not found", ErrProviderNotFound, ErrProviderNotFound},
		{"provider failed", ErrProviderFailed, ErrProviderFailed},
		{"wrapped provider error with canary", errors.Join(ErrProviderLocked, errors.New("canary="+canarySecret)), ErrProviderLocked},
		{"unknown error with canary", errors.New("provider exploded canary=" + canarySecret), ErrProviderFailed},
	}
	for _, tc := range providerCases {
		t.Run("load/"+tc.name, func(t *testing.T) {
			p := t018NewFakeProvider()
			p.exists = true
			p.rec = RootRecord{RootLineage: lineage, Root: append([]byte(nil), rootSnapshot...)}
			p.loadErr = tc.err
			_, err := OpenKeyCustodian(ctx, KeyCustodianConfig{Store: st, Provider: p})
			if err == nil {
				t.Fatal("OpenKeyCustodian succeeded despite provider error")
			}
			if !errors.Is(err, tc.want) {
				t.Errorf("error = %v, want %v", err, tc.want)
			}
			if strings.Contains(err.Error(), canarySecret) {
				t.Errorf("error leaked provider error text/canary: %v", err)
			}
		})
	}
	for _, tc := range []struct {
		name string
		err  error
		want error
	}{
		{"probe unavailable", ErrProviderUnavailable, ErrProviderUnavailable},
		{"probe canary locked", errors.Join(ErrProviderLocked, errors.New(canarySecret)), ErrProviderLocked},
		{"probe unknown", errors.New("probe failed canary=" + canarySecret), ErrProviderFailed},
	} {
		t.Run("probe/"+tc.name, func(t *testing.T) {
			p := t018NewFakeProvider()
			p.probeErr = tc.err
			_, err := OpenKeyCustodian(ctx, KeyCustodianConfig{Store: st, Provider: p})
			if err == nil || !errors.Is(err, tc.want) {
				t.Errorf("error = %v, want %v", err, tc.want)
			}
			if strings.Contains(err.Error(), canarySecret) {
				t.Errorf("probe error leaked canary: %v", err)
			}
		})
	}

	// Dishonest provider label ("hardware-backed") must be rejected.
	pBadLabel := t018NewFakeProvider()
	pBadLabel.exists = true
	pBadLabel.rec = RootRecord{RootLineage: lineage, Root: append([]byte(nil), rootSnapshot...)}
	pBadLabel.info = ProviderInfo{Kind: ProviderKindOSStore, ProtectionLevel: "hardware-backed"}
	if _, err := OpenKeyCustodian(ctx, KeyCustodianConfig{Store: st, Provider: pBadLabel}); !errors.Is(err, ErrProviderFailed) {
		t.Errorf("hardware-backed label error = %v, want ErrProviderFailed", err)
	}

	// Missing provider item while DB has metadata: fail closed, no silent new
	// root or metadata reset.
	pMissing := t018NewFakeProvider()
	if _, err := OpenKeyCustodian(ctx, KeyCustodianConfig{Store: st, Provider: pMissing}); !errors.Is(err, ErrProviderNotFound) {
		t.Errorf("missing provider item error = %v, want ErrProviderNotFound", err)
	}
	if len(t018ReadLineageRows(t, st)) != 1 || len(t018ReadKeyRows(t, st)) != 1 {
		t.Errorf("failed open mutated metadata")
	}

	// Provider root lineage mismatch -> fail closed.
	pWrongLineage := t018NewFakeProvider()
	pWrongLineage.exists = true
	pWrongLineage.rec = RootRecord{RootLineage: "lineage-attacker", Root: append([]byte(nil), rootSnapshot...)}
	if _, err := OpenKeyCustodian(ctx, KeyCustodianConfig{Store: st, Provider: pWrongLineage}); !errors.Is(err, ErrLineageMismatch) {
		t.Errorf("lineage mismatch error = %v, want ErrLineageMismatch", err)
	}

	// Provider root changed under the same lineage -> derived public key
	// mismatch with DB metadata cache -> fail closed.
	pWrongRoot := t018NewFakeProvider()
	pWrongRoot.exists = true
	changedRoot := append([]byte(nil), rootSnapshot...)
	changedRoot[0] ^= 0xff
	pWrongRoot.rec = RootRecord{RootLineage: lineage, Root: changedRoot}
	if _, err := OpenKeyCustodian(ctx, KeyCustodianConfig{Store: st, Provider: pWrongRoot}); !errors.Is(err, ErrKeyMetadataMismatch) {
		t.Errorf("changed root error = %v, want ErrKeyMetadataMismatch", err)
	}

	// DB-only tampering of the active public key must be detected against the
	// ROOT-derived key.
	pGood := t018NewFakeProvider()
	pGood.exists = true
	pGood.rec = RootRecord{RootLineage: lineage, Root: append([]byte(nil), rootSnapshot...)}
	goodKeys := t018ReadKeyRows(t, st)
	if len(goodKeys) != 1 {
		t.Fatalf("good keys = %d", len(goodKeys))
	}
	originalPub := append(ed25519.PublicKey(nil), goodKeys[0].PublicKey...)
	tamperedPub := make([]byte, 32)
	if err := st.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE audit_keys SET public_key = ? WHERE purpose = ? AND key_version = 1`, tamperedPub, KeyPurposeSigning)
		return err
	}); err != nil {
		t.Fatalf("tamper public key: %v", err)
	}
	if _, err := OpenKeyCustodian(ctx, KeyCustodianConfig{Store: st, Provider: pGood}); !errors.Is(err, ErrKeyMetadataMismatch) {
		t.Errorf("public key metadata tamper error = %v, want ErrKeyMetadataMismatch", err)
	}
	// Restore.
	if err := st.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE audit_keys SET public_key = ? WHERE purpose = ? AND key_version = 1`, originalPub, KeyPurposeSigning)
		return err
	}); err != nil {
		t.Fatalf("restore public key: %v", err)
	}

	// Honest provider metadata stored in DB must match provider info; a
	// tampered protection label is rejected.
	if err := st.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE audit_keys SET protection_level = 'hardware-backed' WHERE purpose = ? AND key_version = 1`, KeyPurposeSigning)
		return err
	}); err != nil {
		t.Fatalf("tamper protection level: %v", err)
	}
	if _, err := OpenKeyCustodian(ctx, KeyCustodianConfig{Store: st, Provider: pGood}); !errors.Is(err, ErrKeyMetadataMismatch) && !errors.Is(err, ErrProviderFailed) {
		t.Errorf("protection metadata tamper error = %v, want fail closed metadata error", err)
	}

	// Sanity: restore provider metadata and reopen succeeds.
	if err := st.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE audit_keys SET protection_level = ? WHERE purpose = ? AND key_version = 1`, ProtectionLevelOSStore, KeyPurposeSigning)
		return err
	}); err != nil {
		t.Fatalf("restore protection level: %v", err)
	}
	reopened, err := OpenKeyCustodian(ctx, KeyCustodianConfig{Store: st, Provider: pGood})
	if err != nil {
		t.Fatalf("OpenKeyCustodian after restore: %v", err)
	}
	_ = reopened.Close()
}

func TestT018CustodianNoKeyMaterialInDBOrErrors(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "1api.db")
	storeInitForTest(t, dbPath)
	st, err := storeOpenForTest(t, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	if err := Migrate(ctx, st); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	provider := t018NewFakeProvider()
	cust, err := InitializeKeyCustodian(ctx, KeyCustodianConfig{Store: st, Provider: provider})
	if err != nil {
		t.Fatalf("InitializeKeyCustodian: %v", err)
	}
	defer cust.Close()
	root := append([]byte(nil), provider.rec.Root...)
	seed, _ := DeriveSigningSeed(root, 1)
	priv := ed25519.NewKeyFromSeed(seed)

	// Metadata rows contain public metadata only.
	keys := t018ReadKeyRows(t, st)
	if len(keys) != 1 {
		t.Fatalf("keys = %d", len(keys))
	}
	if bytes.Contains(keys[0].PublicKey, seed) || bytes.Equal(keys[0].PublicKey, seed) {
		t.Fatalf("audit_keys public_key contains private/derived secret material")
	}
	secrets := [][]byte{
		root, seed, priv,
		[]byte(hex.EncodeToString(root)), []byte(base64.StdEncoding.EncodeToString(root)),
		[]byte(hex.EncodeToString(seed)), []byte(base64.StdEncoding.EncodeToString(seed)),
		[]byte(hex.EncodeToString(priv[:32])), []byte(base64.StdEncoding.EncodeToString(priv[:32])),
	}
	for _, name := range []string{"1api.db", "1api.db-wal", "1api.db-shm"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			t.Fatalf("read %s: %v", name, err)
		}
		for _, s := range secrets {
			if len(s) > 0 && bytes.Contains(data, s) {
				t.Errorf("%s contains secret key material", name)
			}
		}
	}

	// Provider failures with canary text never leak into custodian errors.
	if err := cust.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	pFail := t018NewFakeProvider()
	pFail.loadErr = errors.New("load exploded canary=" + canarySecret + " root=" + hex.EncodeToString(root))
	_, err = OpenKeyCustodian(ctx, KeyCustodianConfig{Store: st, Provider: pFail})
	if err == nil {
		t.Fatal("Open succeeded despite failure")
	}
	if strings.Contains(err.Error(), canarySecret) || strings.Contains(err.Error(), hex.EncodeToString(root)) {
		t.Errorf("custodian error leaked provider text/root: %v", err)
	}
	// Canceled context fails closed promptly and leaks nothing.
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	pCancel := t018NewFakeProvider()
	pCancel.exists = true
	pCancel.rec = RootRecord{RootLineage: provider.rec.RootLineage, Root: root}
	if _, err := OpenKeyCustodian(canceled, KeyCustodianConfig{Store: st, Provider: pCancel}); err == nil {
		t.Errorf("Open succeeded with canceled context")
	}
}
