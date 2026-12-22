package vault

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"1api.local/core/internal/keyprovider"
)

func TestVaultRotationAtomicSwitchAndOldVersionRetained(t *testing.T) {
	env := newVaultEnv(t)
	secret1 := []byte("sk-CANARY-ROTATE-V1-0123456789")
	secret2 := []byte("sk-CANARY-ROTATE-V2-0123456789")
	meta := env.importSecret(secret1, "Rotation")
	id := meta.CredentialID

	v1CT := env.queryBlob(`SELECT ciphertext FROM vault_credential_versions WHERE credential_id=? AND version=1`, id)
	v1Nonce := env.queryBlob(`SELECT secret_nonce FROM vault_credential_versions WHERE credential_id=? AND version=1`, id)
	v1Wrapped := env.queryBlob(`SELECT wrapped_dek FROM vault_credential_versions WHERE credential_id=? AND version=1`, id)
	v1WrapNonce := env.queryBlob(`SELECT dek_wrap_nonce FROM vault_credential_versions WHERE credential_id=? AND version=1`, id)

	hook := &hookRecorder{}
	hook.fn = func(ctx context.Context, tx *sql.Tx) error {
		// The mutation must already be visible in the same tx before audit.
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM vault_credential_versions WHERE credential_id=?`, id).Scan(&count); err != nil {
			return err
		}
		if count != 2 {
			return errors.New("rotation mutation not visible inside audit hook transaction")
		}
		return nil
	}
	env.clock.advance(1)
	rotated, err := env.core.RotateCredential(env.ctx, RotateRequest{
		Actor: "actor-1", Purpose: "vault-test", ScopeOrg: ScopeOrgLocal,
		CredentialID: id, NewSecret: secret2,
	}, hook.hook)
	if err != nil {
		t.Fatalf("RotateCredential: %v", err)
	}
	if hook.calls != 1 {
		t.Fatalf("audit hook calls = %d, want 1", hook.calls)
	}
	if rotated.ActiveVersion == nil || *rotated.ActiveVersion != 2 {
		t.Fatalf("active_version = %v, want 2", rotated.ActiveVersion)
	}
	if len(rotated.Versions) != 2 {
		t.Fatalf("versions = %d, want 2", len(rotated.Versions))
	}
	var v1, v2 VersionMetadata
	for _, v := range rotated.Versions {
		switch v.Version {
		case 1:
			v1 = v
		case 2:
			v2 = v
		}
	}
	if v1.Status != VersionStatusRetired || v1.RetiredAt == nil || v1.ActivatedAt == nil {
		t.Fatalf("v1 metadata = %+v, want retired with retired_at", v1)
	}
	if v2.Status != VersionStatusActive || v2.ActivatedAt == nil || v2.RetiredAt != nil {
		t.Fatalf("v2 metadata = %+v, want active", v2)
	}
	if v1.SecretAlgorithmID != AlgorithmAES256GCM || v2.SecretAlgorithmID != AlgorithmAES256GCM ||
		v1.KEKVersion != 1 || v2.KEKVersion != 1 || v1.ProviderMetadataDigest != v2.ProviderMetadataDigest {
		t.Fatalf("version metadata mismatch: v1=%+v v2=%+v", v1, v2)
	}

	// Old version row retained byte-for-byte (ciphertext/wrapped DEK kept).
	if got := env.queryBlob(`SELECT ciphertext FROM vault_credential_versions WHERE credential_id=? AND version=1`, id); !bytes.Equal(got, v1CT) {
		t.Fatal("v1 ciphertext changed during rotation")
	}
	if got := env.queryBlob(`SELECT secret_nonce FROM vault_credential_versions WHERE credential_id=? AND version=1`, id); !bytes.Equal(got, v1Nonce) {
		t.Fatal("v1 nonce changed during rotation")
	}
	if got := env.queryBlob(`SELECT wrapped_dek FROM vault_credential_versions WHERE credential_id=? AND version=1`, id); !bytes.Equal(got, v1Wrapped) {
		t.Fatal("v1 wrapped DEK changed during rotation")
	}
	if got := env.queryBlob(`SELECT dek_wrap_nonce FROM vault_credential_versions WHERE credential_id=? AND version=1`, id); !bytes.Equal(got, v1WrapNonce) {
		t.Fatal("v1 wrap nonce changed during rotation")
	}
	// New version uses fresh DEK/nonce/ciphertext.
	v2CT := env.queryBlob(`SELECT ciphertext FROM vault_credential_versions WHERE credential_id=? AND version=2`, id)
	v2Wrapped := env.queryBlob(`SELECT wrapped_dek FROM vault_credential_versions WHERE credential_id=? AND version=2`, id)
	if bytes.Equal(v2CT, v1CT) || bytes.Equal(v2Wrapped, v1Wrapped) {
		t.Fatal("rotation reused ciphertext or wrapped DEK across versions")
	}

	if got := env.decryptSecret(id); !bytes.Equal(got, secret2) {
		t.Fatalf("active decrypt after rotation returned wrong secret")
	}
	if got := env.decryptRetiredVersion(id, 1); !bytes.Equal(got, secret1) {
		t.Fatalf("retained v1 decrypt returned wrong secret")
	}
	if got := env.queryInt(`SELECT count(*) FROM vault_credential_versions WHERE credential_id=? AND status='active'`, id); got != 1 {
		t.Fatalf("active version count = %d, want 1", got)
	}
	// Old version is never deleted.
	if got := env.queryInt(`SELECT count(*) FROM vault_credential_versions WHERE credential_id=?`, id); got != 2 {
		t.Fatalf("version row count = %d, want 2", got)
	}
}

func TestVaultRotationRollbackOnHookFailure(t *testing.T) {
	env := newVaultEnv(t)
	secret1 := []byte("sk-CANARY-ROTATE-ROLLBACK-V1-0123456789")
	secret2 := []byte("sk-CANARY-ROTATE-ROLLBACK-V2-0123456789")
	meta := env.importSecret(secret1, "Rotation rollback")
	id := meta.CredentialID
	v1CT := env.queryBlob(`SELECT ciphertext FROM vault_credential_versions WHERE credential_id=? AND version=1`, id)

	hook := &hookRecorder{}
	hook.fn = func(ctx context.Context, tx *sql.Tx) error {
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM vault_credential_versions WHERE credential_id=?`, id).Scan(&count); err != nil {
			return err
		}
		if count != 2 {
			return errors.New("expected rotated rows before failing audit hook")
		}
		return failingHook(ctx, tx)
	}
	_, err := env.core.RotateCredential(env.ctx, RotateRequest{
		Actor: "actor-1", Purpose: "vault-test", ScopeOrg: ScopeOrgLocal,
		CredentialID: id, NewSecret: secret2,
	}, hook.hook)
	if !errors.Is(err, ErrVaultAuditUnavailable) {
		t.Fatalf("RotateCredential hook failure = %v, want ErrVaultAuditUnavailable", err)
	}
	if hook.calls != 1 {
		t.Fatalf("hook calls = %d, want 1", hook.calls)
	}
	if strings.Contains(err.Error(), "CANARY-HOOK-TEXT") {
		t.Fatalf("rotate error leaked hook error text: %v", err)
	}
	got, err := env.core.GetCredential(env.ctx, id)
	if err != nil {
		t.Fatalf("GetCredential after rollback: %v", err)
	}
	if got.ActiveVersion == nil || *got.ActiveVersion != 1 || len(got.Versions) != 1 || got.Versions[0].Status != VersionStatusActive {
		t.Fatalf("credential state changed despite rollback: %+v", got)
	}
	if n := env.queryInt(`SELECT count(*) FROM vault_credential_versions WHERE credential_id=? AND version=2`, id); n != 0 {
		t.Fatalf("v2 row remains after rollback: count=%d", n)
	}
	if gotCT := env.queryBlob(`SELECT ciphertext FROM vault_credential_versions WHERE credential_id=? AND version=1`, id); !bytes.Equal(gotCT, v1CT) {
		t.Fatal("v1 ciphertext changed after rollback")
	}
	if dec := env.decryptSecret(id); !bytes.Equal(dec, secret1) {
		t.Fatalf("decrypt after rollback returned wrong secret")
	}
}

func TestVaultRotationRejectsInvalidStates(t *testing.T) {
	env := newVaultEnv(t)
	secret := []byte("sk-CANARY-ROTATE-INVALID-0123456789")
	meta := env.importSecret(secret, "Invalid rotation")
	id := meta.CredentialID

	if _, err := env.core.RotateCredential(env.ctx, RotateRequest{
		Actor: "actor-1", Purpose: "vault-test", ScopeOrg: ScopeOrgLocal,
		CredentialID: "cred-missing", NewSecret: secret,
	}, noopHook); !errors.Is(err, ErrCredentialNotFound) {
		t.Fatalf("rotate missing = %v, want ErrCredentialNotFound", err)
	}

	badInputs := []RotateRequest{
		{Actor: "", Purpose: "p", ScopeOrg: ScopeOrgLocal, CredentialID: id, NewSecret: secret},
		{Actor: "a", Purpose: "", ScopeOrg: ScopeOrgLocal, CredentialID: id, NewSecret: secret},
		{Actor: "a", Purpose: "p", ScopeOrg: "org-1", CredentialID: id, NewSecret: secret},
		{Actor: "a", Purpose: "p", ScopeOrg: ScopeOrgLocal, CredentialID: id, NewSecret: nil},
		{Actor: "a", Purpose: "p", ScopeOrg: ScopeOrgLocal, CredentialID: id, NewSecret: make([]byte, MaxSecretBytes+1)},
	}
	for i, req := range badInputs {
		hook := &hookRecorder{}
		if _, err := env.core.RotateCredential(env.ctx, req, hook.hook); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("bad input %d: error = %v, want ErrInvalidInput", i, err)
		}
		if hook.calls != 0 {
			t.Errorf("bad input %d invoked audit hook %d times, want 0", i, hook.calls)
		}
	}

	// Suspended credentials refuse rotation with no mutation.
	env2 := newVaultEnv(t)
	m2 := env2.importSecret(secret, "Suspended")
	env2.execSQL(`UPDATE vault_credentials SET status='suspended' WHERE credential_id=?`, m2.CredentialID)
	hook := &hookRecorder{}
	if _, err := env2.core.RotateCredential(env2.ctx, RotateRequest{
		Actor: "actor-1", Purpose: "vault-test", ScopeOrg: ScopeOrgLocal,
		CredentialID: m2.CredentialID, NewSecret: []byte("sk-CANARY-NEW-0123456789"),
	}, hook.hook); !errors.Is(err, ErrCredentialSuspended) {
		t.Fatalf("rotate suspended = %v, want ErrCredentialSuspended", err)
	}
	if hook.calls != 0 {
		t.Fatalf("rejected rotation invoked audit hook %d times", hook.calls)
	}
	if n := env2.queryInt(`SELECT count(*) FROM vault_credential_versions WHERE credential_id=?`, m2.CredentialID); n != 1 {
		t.Fatalf("suspended rotation mutated versions: %d rows", n)
	}

	// Locally revoked credentials refuse rotation.
	revoked := env.importSecret(secret, "Revoked")
	if _, err := env.core.RevokeLocal(env.ctx, RevokeLocalRequest{
		Actor: "actor-1", Purpose: "vault-test", ScopeOrg: ScopeOrgLocal,
		CredentialID: revoked.CredentialID, ReasonCode: "test",
	}, noopHook); err != nil {
		t.Fatalf("RevokeLocal: %v", err)
	}
	if _, err := env.core.RotateCredential(env.ctx, RotateRequest{
		Actor: "actor-1", Purpose: "vault-test", ScopeOrg: ScopeOrgLocal,
		CredentialID: revoked.CredentialID, NewSecret: []byte("sk-CANARY-NEW-0123456789"),
	}, noopHook); !errors.Is(err, ErrCredentialRevoked) {
		t.Fatalf("rotate revoked = %v, want ErrCredentialRevoked", err)
	}
}

func TestVaultRevokeLocalMarksVersionsAndBlocksNextUse(t *testing.T) {
	env := newVaultEnv(t)
	secret1 := []byte("sk-CANARY-REVOKE-V1-0123456789")
	secret2 := []byte("sk-CANARY-REVOKE-V2-0123456789")
	meta := env.importSecret(secret1, "Revoke")
	id := meta.CredentialID
	if _, err := env.core.RotateCredential(env.ctx, RotateRequest{
		Actor: "actor-1", Purpose: "vault-test", ScopeOrg: ScopeOrgLocal,
		CredentialID: id, NewSecret: secret2,
	}, noopHook); err != nil {
		t.Fatalf("RotateCredential: %v", err)
	}
	v1CT := env.queryBlob(`SELECT ciphertext FROM vault_credential_versions WHERE credential_id=? AND version=1`, id)
	v2CT := env.queryBlob(`SELECT ciphertext FROM vault_credential_versions WHERE credential_id=? AND version=2`, id)
	v1Wrapped := env.queryBlob(`SELECT wrapped_dek FROM vault_credential_versions WHERE credential_id=? AND version=1`, id)
	v2Wrapped := env.queryBlob(`SELECT wrapped_dek FROM vault_credential_versions WHERE credential_id=? AND version=2`, id)

	hook := &hookRecorder{}
	hook.fn = func(ctx context.Context, tx *sql.Tx) error {
		var status string
		if err := tx.QueryRowContext(ctx, `SELECT status FROM vault_credentials WHERE credential_id=?`, id).Scan(&status); err != nil {
			return err
		}
		if status != CredentialStatusRevokedLocal {
			return errors.New("revocation not visible inside audit hook tx")
		}
		return nil
	}
	revoked, err := env.core.RevokeLocal(env.ctx, RevokeLocalRequest{
		Actor: "actor-1", Purpose: "vault-test", ScopeOrg: ScopeOrgLocal,
		CredentialID: id, ReasonCode: "operator-request",
	}, hook.hook)
	if err != nil {
		t.Fatalf("RevokeLocal: %v", err)
	}
	if hook.calls != 1 {
		t.Fatalf("revoke audit hook calls = %d, want 1", hook.calls)
	}
	if revoked.Status != CredentialStatusRevokedLocal || revoked.ActiveVersion != nil {
		t.Fatalf("revoked metadata = %+v", revoked)
	}
	if len(revoked.Versions) != 2 {
		t.Fatalf("versions = %d, want 2 retained", len(revoked.Versions))
	}
	for _, v := range revoked.Versions {
		if v.Status != VersionStatusRevokedLocal || v.RevokedAt == nil {
			t.Fatalf("version %d not marked revoked_local with revoked_at: %+v", v.Version, v)
		}
	}
	if got := env.queryBlob(`SELECT ciphertext FROM vault_credential_versions WHERE credential_id=? AND version=1`, id); !bytes.Equal(got, v1CT) {
		t.Fatal("v1 ciphertext not retained on revoke")
	}
	if got := env.queryBlob(`SELECT ciphertext FROM vault_credential_versions WHERE credential_id=? AND version=2`, id); !bytes.Equal(got, v2CT) {
		t.Fatal("v2 ciphertext not retained on revoke")
	}
	if got := env.queryBlob(`SELECT wrapped_dek FROM vault_credential_versions WHERE credential_id=? AND version=1`, id); !bytes.Equal(got, v1Wrapped) {
		t.Fatal("v1 wrapped DEK not retained on revoke")
	}
	if got := env.queryBlob(`SELECT wrapped_dek FROM vault_credential_versions WHERE credential_id=? AND version=2`, id); !bytes.Equal(got, v2Wrapped) {
		t.Fatal("v2 wrapped DEK not retained on revoke")
	}

	// Next decrypt-for-use is denied immediately (audited denied path).
	decHook := &hookRecorder{}
	outcome, use, derr := env.core.DecryptForUse(env.ctx, env.decryptReq(id), decHook.hook)
	assertDecryptDenied(t, outcome, use, derr, ReasonCredentialRevoked, ErrCredentialRevoked)
	if decHook.calls != 1 {
		t.Fatalf("denied decrypt audit hook calls = %d, want 1", decHook.calls)
	}

	// Second local revoke is an invalid transition with no mutation.
	if _, err := env.core.RevokeLocal(env.ctx, RevokeLocalRequest{
		Actor: "actor-1", Purpose: "vault-test", ScopeOrg: ScopeOrgLocal,
		CredentialID: id, ReasonCode: "again",
	}, noopHook); !errors.Is(err, ErrStateTransitionInvalid) {
		t.Fatalf("second RevokeLocal = %v, want ErrStateTransitionInvalid", err)
	}
	if _, err := env.core.RevokeLocal(env.ctx, RevokeLocalRequest{
		Actor: "actor-1", Purpose: "vault-test", ScopeOrg: ScopeOrgLocal,
		CredentialID: "cred-missing", ReasonCode: "x",
	}, noopHook); !errors.Is(err, ErrCredentialNotFound) {
		t.Fatalf("RevokeLocal missing = %v, want ErrCredentialNotFound", err)
	}
}

func TestVaultRevokeLocalRollbackOnHookFailure(t *testing.T) {
	env := newVaultEnv(t)
	secret := []byte("sk-CANARY-REVOKE-ROLLBACK-0123456789")
	meta := env.importSecret(secret, "Revoke rollback")
	id := meta.CredentialID
	_, err := env.core.RevokeLocal(env.ctx, RevokeLocalRequest{
		Actor: "actor-1", Purpose: "vault-test", ScopeOrg: ScopeOrgLocal,
		CredentialID: id, ReasonCode: "test",
	}, failingHook)
	if !errors.Is(err, ErrVaultAuditUnavailable) {
		t.Fatalf("RevokeLocal hook failure = %v, want ErrVaultAuditUnavailable", err)
	}
	got, err := env.core.GetCredential(env.ctx, id)
	if err != nil {
		t.Fatalf("GetCredential after rollback: %v", err)
	}
	if got.Status != CredentialStatusActive || got.ActiveVersion == nil || *got.ActiveVersion != 1 {
		t.Fatalf("credential changed despite hook failure rollback: %+v", got)
	}
	if got.Versions[0].Status != VersionStatusActive || got.Versions[0].RevokedAt != nil {
		t.Fatalf("version changed despite hook failure rollback: %+v", got.Versions[0])
	}
	if dec := env.decryptSecret(id); !bytes.Equal(dec, secret) {
		t.Fatalf("decrypt after rollback failed")
	}
}

func TestVaultImportHookAndValidationSemantics(t *testing.T) {
	env := newVaultEnv(t)
	secret := []byte("sk-CANARY-IMPORT-HOOK-0123456789")
	req := ImportRequest{
		Actor: "actor-1", Purpose: "vault-test", ScopeOrg: ScopeOrgLocal,
		ProviderID: env.providerID, Label: "Hook import", Secret: secret,
	}
	hook := &hookRecorder{}
	hook.fn = func(ctx context.Context, tx *sql.Tx) error {
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM vault_credentials`).Scan(&count); err != nil {
			return err
		}
		if count != 1 {
			return errors.New("import mutation not visible inside audit hook tx")
		}
		return nil
	}
	meta, err := env.core.ImportCredential(env.ctx, req, hook.hook)
	if err != nil {
		t.Fatalf("ImportCredential: %v", err)
	}
	if hook.calls != 1 {
		t.Fatalf("import hook calls = %d, want 1", hook.calls)
	}
	if env.queryInt(`SELECT count(*) FROM vault_credentials WHERE credential_id=?`, meta.CredentialID) != 1 {
		t.Fatal("credential row missing after import")
	}

	// Nil hook fails closed with no mutation.
	req2 := req
	req2.Secret = []byte("sk-CANARY-IMPORT-NIL-HOOK-0123456789")
	if _, err := env.core.ImportCredential(env.ctx, req2, nil); !errors.Is(err, ErrVaultAuditUnavailable) {
		t.Fatalf("import nil hook = %v, want ErrVaultAuditUnavailable", err)
	}
	if got := env.queryInt(`SELECT count(*) FROM vault_credentials`); got != 1 {
		t.Fatalf("nil-hook import persisted rows: %d", got)
	}

	// Failing hook rolls back provider/credential/version inserts.
	req3 := req
	req3.Secret = []byte("sk-CANARY-IMPORT-FAIL-HOOK-0123456789")
	if _, err := env.core.ImportCredential(env.ctx, req3, failingHook); !errors.Is(err, ErrVaultAuditUnavailable) {
		t.Fatalf("import failing hook = %v, want ErrVaultAuditUnavailable", err)
	}
	if got := env.queryInt(`SELECT count(*) FROM vault_credentials`); got != 1 {
		t.Fatalf("failed-hook import persisted rows: %d", got)
	}
	if got := env.queryInt(`SELECT count(*) FROM vault_credential_versions`); got != 1 {
		t.Fatalf("failed-hook import persisted version rows: %d", got)
	}

	// Malformed requests are rejected before any DB read/audit hook.
	bad := []ImportRequest{
		{Actor: "", Purpose: "p", ScopeOrg: ScopeOrgLocal, ProviderID: env.providerID, Label: "x", Secret: secret},
		{Actor: "a", Purpose: "", ScopeOrg: ScopeOrgLocal, ProviderID: env.providerID, Label: "x", Secret: secret},
		{Actor: "a", Purpose: "p", ScopeOrg: "", ProviderID: env.providerID, Label: "x", Secret: secret},
		{Actor: "a", Purpose: "p", ScopeOrg: "org-1", ProviderID: env.providerID, Label: "x", Secret: secret},
		{Actor: "a", Purpose: "p", ScopeOrg: ScopeOrgLocal, ProviderID: env.providerID, Label: "", Secret: secret},
		{Actor: "a", Purpose: "p", ScopeOrg: ScopeOrgLocal, ProviderID: env.providerID, Label: "x", Secret: nil},
		{Actor: "a", Purpose: "p", ScopeOrg: ScopeOrgLocal, ProviderID: env.providerID, Label: "x", Secret: make([]byte, MaxSecretBytes+1)},
		{Actor: "a", Purpose: "p", ScopeOrg: ScopeOrgLocal, ProviderID: "prov-missing", Label: "x", Secret: secret},
	}
	for i, r := range bad {
		h := &hookRecorder{}
		if _, err := env.core.ImportCredential(env.ctx, r, h.hook); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("bad import %d error = %v, want ErrInvalidInput", i, err)
		}
		if h.calls != 0 {
			t.Errorf("bad import %d called audit hook %d times", i, h.calls)
		}
	}
	if got := env.queryInt(`SELECT count(*) FROM vault_credentials`); got != 1 {
		t.Fatalf("malformed imports persisted rows: %d", got)
	}
}

func TestVaultProviderAndKEKMetaHookFailClosed(t *testing.T) {
	env := newVaultEnv(t)

	// Duplicate vault_kek_meta is rejected.
	if _, err := env.core.InitializeKEKMeta(env.ctx, env.kekInfo, noopHook); !errors.Is(err, ErrVaultAlreadyInitialized) {
		t.Fatalf("duplicate InitializeKEKMeta = %v, want ErrVaultAlreadyInitialized", err)
	}
	if _, err := env.core.InitializeKEKMeta(env.ctx, env.kekInfo, nil); !errors.Is(err, ErrVaultAuditUnavailable) {
		t.Fatalf("InitializeKEKMeta nil hook = %v, want ErrVaultAuditUnavailable", err)
	}

	// PutProvider malformed metadata_json (duplicate key) rejected before hook.
	badRec := defaultProviderRecord()
	badRec.MetadataJSON = `{"a":1,"a":2}`
	hook := &hookRecorder{}
	if _, err := env.core.PutProvider(env.ctx, badRec, hook.hook); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("PutProvider duplicate JSON = %v, want ErrInvalidInput", err)
	}
	if hook.calls != 0 {
		t.Fatalf("malformed PutProvider called hook %d times", hook.calls)
	}

	// PutProvider hook failure rolls back the provider change.
	updated := defaultProviderRecord()
	updated.MetadataJSON = `{"region":"eu","tier":9}`
	beforeDigest := env.queryString(`SELECT metadata_digest FROM vault_providers WHERE provider_id=?`, env.providerID)
	if _, err := env.core.PutProvider(env.ctx, updated, failingHook); !errors.Is(err, ErrVaultAuditUnavailable) {
		t.Fatalf("PutProvider hook failure = %v, want ErrVaultAuditUnavailable", err)
	}
	afterDigest := env.queryString(`SELECT metadata_digest FROM vault_providers WHERE provider_id=?`, env.providerID)
	if beforeDigest != afterDigest {
		t.Fatalf("provider update committed despite hook failure")
	}

	// PutProvider nil hook fails closed.
	if _, err := env.core.PutProvider(env.ctx, updated, nil); !errors.Is(err, ErrVaultAuditUnavailable) {
		t.Fatalf("PutProvider nil hook = %v, want ErrVaultAuditUnavailable", err)
	}
	if got := env.queryString(`SELECT metadata_digest FROM vault_providers WHERE provider_id=?`, env.providerID); got != beforeDigest {
		t.Fatalf("provider digest changed after nil hook")
	}
}

func TestVaultDecryptHookFailClosedAndLockedState(t *testing.T) {
	t.Run("allowed decrypt hook failure returns no secret", func(t *testing.T) {
		env := newVaultEnv(t)
		secret := []byte("sk-CANARY-DECRYPT-HOOK-FAIL-0123456789")
		meta := env.importSecret(secret, "Decrypt hook fail")
		outcome, use, err := env.core.DecryptForUse(env.ctx, env.decryptReq(meta.CredentialID), failingHook)
		if !errors.Is(err, ErrVaultAuditUnavailable) {
			t.Fatalf("DecryptForUse hook failure = %v, want ErrVaultAuditUnavailable", err)
		}
		if use != nil {
			use.Release()
			t.Fatal("hook failure returned a use handle/secret")
		}
		if strings.Contains(err.Error(), "CANARY-HOOK-TEXT") {
			t.Fatalf("error leaked hook error text: %v", err)
		}
		if strings.Contains(err.Error(), string(secret)) {
			t.Fatalf("error leaked secret: %v", err)
		}
		_ = outcome
		// No plaintext cache: next call with a healthy hook succeeds.
		if got := env.decryptSecret(meta.CredentialID); !bytes.Equal(got, secret) {
			t.Fatalf("decrypt after hook failure returned wrong secret")
		}
	})

	t.Run("nil hook fails closed", func(t *testing.T) {
		env := newVaultEnv(t)
		meta := env.importSecret([]byte("sk-CANARY-NIL-HOOK-DECRYPT-0123456789"), "nil hook")
		_, use, err := env.core.DecryptForUse(env.ctx, env.decryptReq(meta.CredentialID), nil)
		if !errors.Is(err, ErrVaultAuditUnavailable) || use != nil {
			t.Fatalf("nil hook DecryptForUse = (use=%v, err=%v), want ErrVaultAuditUnavailable", use, err)
		}
	})

	t.Run("denied path hook failure returns audit error and no secret", func(t *testing.T) {
		env := newVaultEnv(t)
		meta := env.importSecret([]byte("sk-CANARY-DENIED-HOOK-FAIL-0123456789"), "denied hook")
		if _, err := env.core.RevokeLocal(env.ctx, RevokeLocalRequest{
			Actor: "actor-1", Purpose: "vault-test", ScopeOrg: ScopeOrgLocal,
			CredentialID: meta.CredentialID, ReasonCode: "test",
		}, noopHook); err != nil {
			t.Fatalf("RevokeLocal: %v", err)
		}
		outcome, use, err := env.core.DecryptForUse(env.ctx, env.decryptReq(meta.CredentialID), failingHook)
		if !errors.Is(err, ErrVaultAuditUnavailable) || use != nil {
			t.Fatalf("denied+hook failure = (use=%v, err=%v), want ErrVaultAuditUnavailable", use, err)
		}
		if outcome.Outcome != OutcomeDenied || outcome.ReasonCode != ReasonCredentialRevoked {
			t.Fatalf("denied outcome = %+v", outcome)
		}
	})

	t.Run("malformed decrypt request rejected before db or audit", func(t *testing.T) {
		env := newVaultEnv(t)
		// Even with an empty database, malformed input fails validation first.
		bad := []DecryptRequest{
			{Actor: "", Purpose: "p", ScopeOrg: ScopeOrgLocal, CredentialID: "cred-12345678"},
			{Actor: "a", Purpose: "", ScopeOrg: ScopeOrgLocal, CredentialID: "cred-12345678"},
			{Actor: "a", Purpose: "p", ScopeOrg: "org-1", CredentialID: "cred-12345678"},
			{Actor: "a", Purpose: "p", ScopeOrg: ScopeOrgLocal, CredentialID: ""},
		}
		for i, req := range bad {
			h := &hookRecorder{}
			outcome, use, err := env.core.DecryptForUse(env.ctx, req, h.hook)
			if !errors.Is(err, ErrInvalidInput) || use != nil || outcome.Outcome != "" {
				t.Errorf("bad decrypt %d = (%+v, %v, %v), want ErrInvalidInput no outcome/use", i, outcome, use, err)
			}
			if h.calls != 0 {
				t.Errorf("bad decrypt %d invoked audit hook %d times", i, h.calls)
			}
		}
	})

	t.Run("closed core fails closed", func(t *testing.T) {
		env := newVaultEnv(t)
		meta := env.importSecret([]byte("sk-CANARY-CLOSED-CORE-0123456789"), "closed")
		if err := env.core.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if err := env.core.Close(); err != nil {
			t.Fatalf("second Close: %v", err)
		}
		h := &hookRecorder{}
		if _, use, err := env.core.DecryptForUse(env.ctx, env.decryptReq(meta.CredentialID), h.hook); !errors.Is(err, ErrVaultLocked) || use != nil {
			t.Fatalf("closed DecryptForUse = (%v, %v), want ErrVaultLocked", use, err)
		}
		if h.calls != 0 {
			t.Fatalf("closed decrypt invoked hook %d times", h.calls)
		}
		if _, err := env.core.GetCredential(env.ctx, meta.CredentialID); !errors.Is(err, ErrVaultLocked) {
			t.Fatalf("closed GetCredential = %v, want ErrVaultLocked", err)
		}
		if _, err := env.core.Unlock(env.ctx); !errors.Is(err, ErrVaultLocked) {
			t.Fatalf("closed Unlock = %v, want ErrVaultLocked", err)
		}
		if _, err := env.core.ImportCredential(env.ctx, ImportRequest{
			Actor: "a", Purpose: "p", ScopeOrg: ScopeOrgLocal, ProviderID: env.providerID, Label: "x", Secret: []byte("sk-x-0123456789"),
		}, noopHook); !errors.Is(err, ErrVaultLocked) {
			t.Fatalf("closed ImportCredential = %v, want ErrVaultLocked", err)
		}
	})
}

func TestVaultCoreCloseSerializesAgainstInFlightProviderCall(t *testing.T) {
	env := newVaultEnv(t)
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	env.provider.mu.Lock()
	env.provider.wrapStarted = started
	env.provider.wrapRelease = release
	env.provider.mu.Unlock()

	importDone := make(chan error, 1)
	go func() {
		_, err := env.core.ImportCredential(env.ctx, ImportRequest{
			Actor: "actor-1", Purpose: "vault-test", ScopeOrg: ScopeOrgLocal,
			ProviderID: env.providerID, Label: "Close race",
			Secret: []byte("sk-CANARY-CLOSE-RACE-0123456789"),
		}, noopHook)
		importDone <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight provider WrapDEK call did not start")
	}

	closeDone := make(chan error, 1)
	go func() { closeDone <- env.core.Close() }()
	select {
	case err := <-closeDone:
		t.Fatalf("Core.Close returned while provider call was in flight (err=%v)", err)
	case <-time.After(50 * time.Millisecond):
		// Expected: Close waits on providerMu for the in-flight provider call.
	}

	close(release)
	select {
	case err := <-importDone:
		if !errors.Is(err, ErrVaultLocked) {
			t.Fatalf("in-flight import during Close = %v, want ErrVaultLocked fail closed", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight import did not return after provider call released")
	}
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Core.Close error = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Core.Close did not finish after in-flight provider call completed")
	}
	if got := env.queryInt(`SELECT count(*) FROM vault_credentials`); got != 0 {
		t.Fatalf("failed in-flight import persisted %d credentials", got)
	}
	env.provider.mu.Lock()
	closeCalls := env.provider.closeCalls
	env.provider.mu.Unlock()
	if closeCalls != 1 {
		t.Fatalf("provider Close calls = %d, want 1", closeCalls)
	}
	if _, use, err := env.core.DecryptForUse(env.ctx, env.decryptReq("cred-missing"), noopHook); !errors.Is(err, ErrVaultLocked) || use != nil {
		t.Fatalf("operation after Close = (use=%v, err=%v), want ErrVaultLocked", use, err)
	}
}

func TestVaultUnlockMetadataValidationAndProviderErrors(t *testing.T) {
	t.Run("missing vault_kek_meta", func(t *testing.T) {
		env := newVaultEnv(t)
		env.execSQL(`DELETE FROM vault_kek_meta WHERE id=1`)
		if _, err := env.core.Unlock(env.ctx); !errors.Is(err, ErrVaultNotInitialized) {
			t.Fatalf("Unlock missing meta = %v, want ErrVaultNotInitialized", err)
		}
	})
	t.Run("provider kind mismatch in metadata", func(t *testing.T) {
		env := newVaultEnv(t)
		env.execSQL(`UPDATE vault_kek_meta SET provider_kind='os-store', protection_level='OS credential store (software-managed)' WHERE id=1`)
		if _, err := env.core.Unlock(env.ctx); !errors.Is(err, ErrKEKMismatch) {
			t.Fatalf("Unlock kind mismatch = %v, want ErrKEKMismatch", err)
		}
	})
	t.Run("kek version without provider item", func(t *testing.T) {
		env := newVaultEnv(t)
		env.execSQL(`UPDATE vault_kek_meta SET kek_version=2 WHERE id=1`)
		if _, err := env.core.Unlock(env.ctx); !errors.Is(err, ErrProviderNotFound) {
			t.Fatalf("Unlock missing versioned KEK = %v, want ErrProviderNotFound", err)
		}
	})
	t.Run("provider returns mismatched KEKInfo", func(t *testing.T) {
		env := newVaultEnv(t)
		wrong := keyprovider.KEKInfo{
			Kind:            keyprovider.KindPassphrase,
			ProtectionLevel: keyprovider.ProtectionLevelPassphrase,
			KekVersion:      2,
			AlgorithmID:     keyprovider.AlgorithmAES256GCM,
		}
		env.provider.unlockInfoOverride = &wrong
		if _, err := env.core.Unlock(env.ctx); !errors.Is(err, ErrKEKMismatch) {
			t.Fatalf("Unlock mismatched KEKInfo = %v, want ErrKEKMismatch", err)
		}
	})
	t.Run("provider error text never leaks", func(t *testing.T) {
		env := newVaultEnv(t)
		env.provider.unlockErr = errors.New("CANARY-RAW-PROVIDER-ERROR sk-secret-text")
		_, err := env.core.Unlock(env.ctx)
		if !errors.Is(err, ErrProviderFailed) {
			t.Fatalf("Unlock raw provider error = %v, want ErrProviderFailed", err)
		}
		if strings.Contains(err.Error(), "CANARY") || strings.Contains(err.Error(), "sk-secret") {
			t.Fatalf("error leaked raw provider text: %v", err)
		}
	})
	t.Run("NewCore rejects dishonest provider label", func(t *testing.T) {
		env := newVaultEnv(t)
		provider := newMemKEKProvider(keyprovider.KindPassphrase)
		provider.probeInfoOverride = &keyprovider.ProviderInfo{
			Kind:            keyprovider.KindPassphrase,
			ProtectionLevel: "hardware-backed",
			AlgorithmID:     keyprovider.AlgorithmAES256GCM,
		}
		if _, err := NewCore(env.ctx, env.st, provider, CoreOptions{}); !errors.Is(err, ErrProviderLabelInvalid) {
			t.Fatalf("NewCore dishonest label = %v, want ErrProviderLabelInvalid", err)
		}
	})
	t.Run("NewCore maps raw probe error and rejects nil inputs", func(t *testing.T) {
		env := newVaultEnv(t)
		provider := newMemKEKProvider(keyprovider.KindPassphrase)
		provider.probeErr = errors.New("CANARY-RAW-PROBE-TEXT")
		_, err := NewCore(env.ctx, env.st, provider, CoreOptions{})
		if !errors.Is(err, ErrProviderFailed) {
			t.Fatalf("NewCore raw probe error = %v, want ErrProviderFailed", err)
		}
		if strings.Contains(err.Error(), "CANARY") {
			t.Fatalf("NewCore error leaked raw probe text: %v", err)
		}
		if _, err := NewCore(env.ctx, nil, provider, CoreOptions{}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("NewCore nil store = %v, want ErrInvalidInput", err)
		}
		if _, err := NewCore(env.ctx, env.st, nil, CoreOptions{}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("NewCore nil provider = %v, want ErrInvalidInput", err)
		}
	})
}

func TestVaultCoreNoPlaintextCanaryInDBWALViewsAndErrors(t *testing.T) {
	env := newVaultEnv(t)
	canary1 := []byte("CANARY-VAULT-DB-SCAN-SECRET-ONE-0123456789")
	canary2 := []byte("CANARY-VAULT-DB-SCAN-SECRET-TWO-0123456789")
	meta := env.importSecret(canary1, "Canary one")
	if _, err := env.core.RotateCredential(env.ctx, RotateRequest{
		Actor: "actor-1", Purpose: "vault-test", ScopeOrg: ScopeOrgLocal,
		CredentialID: meta.CredentialID, NewSecret: canary2,
	}, noopHook); err != nil {
		t.Fatalf("RotateCredential: %v", err)
	}

	views := []any{}
	got, err := env.core.GetCredential(env.ctx, meta.CredentialID)
	if err != nil {
		t.Fatalf("GetCredential: %v", err)
	}
	list, err := env.core.ListCredentials(env.ctx)
	if err != nil {
		t.Fatalf("ListCredentials: %v", err)
	}
	views = append(views, got, list)
	dec := env.decryptSecret(meta.CredentialID)
	if !bytes.Equal(dec, canary2) {
		t.Fatalf("decrypt returned wrong secret")
	}
	wipeBytes(dec)
	for i, view := range views {
		raw, jerr := json.Marshal(view)
		if jerr != nil {
			t.Fatalf("marshal view %d: %v", i, jerr)
		}
		if bytes.Contains(raw, canary1) || bytes.Contains(raw, canary2) {
			t.Fatalf("metadata view %d contains plaintext canary", i)
		}
	}

	// Error values from a denied path never contain canary secret material.
	if _, err := env.core.RevokeLocal(env.ctx, RevokeLocalRequest{
		Actor: "actor-1", Purpose: "vault-test", ScopeOrg: ScopeOrgLocal,
		CredentialID: meta.CredentialID, ReasonCode: "canary-check",
	}, noopHook); err != nil {
		t.Fatalf("RevokeLocal: %v", err)
	}
	outcome, use, derr := env.core.DecryptForUse(env.ctx, env.decryptReq(meta.CredentialID), noopHook)
	if derr == nil || use != nil || outcome.Outcome != OutcomeDenied {
		t.Fatalf("expected denied decrypt, got outcome=%+v use=%v err=%v", outcome, use, derr)
	}
	outcomeJSON, _ := json.Marshal(outcome)
	if bytes.Contains([]byte(derr.Error()), canary1) || bytes.Contains([]byte(derr.Error()), canary2) ||
		bytes.Contains(outcomeJSON, canary1) || bytes.Contains(outcomeJSON, canary2) {
		t.Fatal("denied outcome/error leaked canary")
	}

	// Close everything and scan raw DB/WAL/SHM directory bytes for plaintext.
	if err := env.core.Close(); err != nil {
		t.Fatalf("core.Close: %v", err)
	}
	if err := env.st.Close(); err != nil {
		t.Fatalf("store.Close: %v", err)
	}
	for _, canary := range [][]byte{canary1, canary2} {
		if hits := scanDirForBytes(t, env.dir, canary); len(hits) > 0 {
			t.Fatalf("plaintext canary found in data-dir files: %v", hits)
		}
	}
	if hits := scanDirForBytes(t, env.dir, []byte("sk-CANARY")); len(hits) > 0 {
		t.Fatalf("plaintext secret prefix found in data-dir files: %v", hits)
	}
}

func TestVaultStateMachineTransitionMatrix(t *testing.T) {
	credTransitions := []struct {
		from, to string
		ok       bool
	}{
		{CredentialStatusImported, CredentialStatusActive, true},
		{CredentialStatusImported, CredentialStatusRevokedLocal, true},
		{CredentialStatusActive, CredentialStatusSuspended, true},
		{CredentialStatusSuspended, CredentialStatusActive, true},
		{CredentialStatusActive, CredentialStatusActive, true},
		{CredentialStatusActive, CredentialStatusRevokedLocal, true},
		{CredentialStatusSuspended, CredentialStatusRevokedLocal, true},
		{CredentialStatusRevokedLocal, CredentialStatusRevokedUpstream, true},
		{CredentialStatusRevokedLocal, CredentialStatusPurged, true},
		{CredentialStatusRevokedUpstream, CredentialStatusPurged, true},
		{CredentialStatusActive, CredentialStatusRevokedUpstream, false},
		{CredentialStatusActive, CredentialStatusPurged, false},
		{CredentialStatusSuspended, CredentialStatusPurged, false},
		{CredentialStatusImported, CredentialStatusPurged, false},
		{CredentialStatusRevokedUpstream, CredentialStatusActive, false},
		{CredentialStatusRevokedUpstream, CredentialStatusRevokedLocal, false},
		{CredentialStatusRevokedLocal, CredentialStatusActive, false},
		{CredentialStatusPurged, CredentialStatusActive, false},
		{CredentialStatusSuspended, CredentialStatusRevokedUpstream, false},
		{CredentialStatusImported, CredentialStatusSuspended, false},
	}
	for _, tc := range credTransitions {
		err := ValidateCredentialTransition(tc.from, tc.to)
		if tc.ok && err != nil {
			t.Errorf("credential %s->%s = %v, want allowed", tc.from, tc.to, err)
		}
		if !tc.ok && !errors.Is(err, ErrStateTransitionInvalid) {
			t.Errorf("credential %s->%s = %v, want ErrStateTransitionInvalid", tc.from, tc.to, err)
		}
	}
	versionTransitions := []struct {
		from, to string
		ok       bool
	}{
		{VersionStatusPending, VersionStatusActive, true},
		{VersionStatusPending, VersionStatusRevokedLocal, true},
		{VersionStatusActive, VersionStatusRetired, true},
		{VersionStatusActive, VersionStatusRevokedLocal, true},
		{VersionStatusRetired, VersionStatusRevokedLocal, true},
		{VersionStatusRevokedLocal, VersionStatusRevokedUpstream, true},
		{VersionStatusRevokedLocal, VersionStatusPurged, true},
		{VersionStatusRevokedUpstream, VersionStatusPurged, true},
		{VersionStatusRetired, VersionStatusActive, false},
		{VersionStatusActive, VersionStatusPending, false},
		{VersionStatusActive, VersionStatusPurged, false},
		{VersionStatusPending, VersionStatusPurged, false},
		{VersionStatusRetired, VersionStatusPurged, false},
		{VersionStatusPending, VersionStatusRetired, false},
		{VersionStatusRevokedUpstream, VersionStatusRevokedLocal, false},
		{VersionStatusRevokedUpstream, VersionStatusActive, false},
		{VersionStatusPurged, VersionStatusRevokedLocal, false},
		{VersionStatusRetired, VersionStatusRetired, false},
	}
	for _, tc := range versionTransitions {
		err := ValidateVersionTransition(tc.from, tc.to)
		if tc.ok && err != nil {
			t.Errorf("version %s->%s = %v, want allowed", tc.from, tc.to, err)
		}
		if !tc.ok && !errors.Is(err, ErrStateTransitionInvalid) {
			t.Errorf("version %s->%s = %v, want ErrStateTransitionInvalid", tc.from, tc.to, err)
		}
	}
}
