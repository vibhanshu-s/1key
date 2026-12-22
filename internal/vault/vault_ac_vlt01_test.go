package vault

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"1api.local/core/internal/keyprovider"
)

func TestACVLT01_EncryptDecryptRoundTripAndMetadataOnly(t *testing.T) {
	env := newVaultEnv(t)
	canary := []byte("sk-CANARY-AC-VLT-01-ROUNDTRIP-0123456789")
	meta := env.importSecret(canary, "Primary key")
	if meta.Status != CredentialStatusActive {
		t.Fatalf("credential status = %q, want active", meta.Status)
	}
	if meta.ActiveVersion == nil || *meta.ActiveVersion != 1 {
		t.Fatalf("active_version = %v, want 1", meta.ActiveVersion)
	}
	if len(meta.Versions) != 1 {
		t.Fatalf("versions = %d, want 1", len(meta.Versions))
	}
	v := meta.Versions[0]
	if v.Status != VersionStatusActive || v.Version != 1 || v.SecretAlgorithmID != AlgorithmAES256GCM ||
		v.DEKWrapAlgorithmID != AlgorithmAES256GCM || v.KEKVersion != 1 || len(v.ProviderMetadataDigest) != 64 {
		t.Fatalf("version metadata = %+v", v)
	}
	if !strings.HasPrefix(meta.CredentialID, "cred-") || len(meta.CredentialID) != 37 {
		t.Fatalf("credential id = %q, want cred- + 32 hex", meta.CredentialID)
	}

	gotMeta, err := env.core.GetCredential(env.ctx, meta.CredentialID)
	if err != nil {
		t.Fatalf("GetCredential: %v", err)
	}
	if gotMeta.CredentialID != meta.CredentialID || gotMeta.Status != CredentialStatusActive || gotMeta.Label != "Primary key" {
		t.Fatalf("GetCredential metadata = %+v", gotMeta)
	}
	list, err := env.core.ListCredentials(env.ctx)
	if err != nil {
		t.Fatalf("ListCredentials: %v", err)
	}
	if len(list) != 1 || list[0].CredentialID != meta.CredentialID {
		t.Fatalf("ListCredentials = %+v", list)
	}
	for name, view := range map[string]any{"import": meta, "get": gotMeta, "list": list} {
		raw, jerr := json.Marshal(view)
		if jerr != nil {
			t.Fatalf("marshal %s metadata: %v", name, jerr)
		}
		if bytes.Contains(raw, canary) {
			t.Fatalf("%s metadata view contains plaintext secret", name)
		}
		if strings.Contains(string(raw), "ciphertext") || strings.Contains(string(raw), "wrapped_dek") || strings.Contains(string(raw), "secret_nonce") {
			t.Fatalf("%s metadata view exposes envelope fields: %s", name, raw)
		}
	}

	// Stored envelope shape / no plaintext column.
	if got := env.queryString(`SELECT secret_algorithm_id FROM vault_credential_versions WHERE credential_id=? AND version=1`, meta.CredentialID); got != AlgorithmAES256GCM {
		t.Fatalf("secret_algorithm_id = %q", got)
	}
	if got := env.queryString(`SELECT dek_wrap_algorithm_id FROM vault_credential_versions WHERE credential_id=? AND version=1`, meta.CredentialID); got != AlgorithmAES256GCM {
		t.Fatalf("dek_wrap_algorithm_id = %q", got)
	}
	if got := env.queryInt(`SELECT kek_version FROM vault_credential_versions WHERE credential_id=? AND version=1`, meta.CredentialID); got != 1 {
		t.Fatalf("kek_version = %d, want 1", got)
	}
	secretNonce := env.queryBlob(`SELECT secret_nonce FROM vault_credential_versions WHERE credential_id=? AND version=1`, meta.CredentialID)
	if len(secretNonce) != SecretNonceSize || allZero(secretNonce) {
		t.Fatalf("secret nonce invalid: len=%d", len(secretNonce))
	}
	ciphertext := env.queryBlob(`SELECT ciphertext FROM vault_credential_versions WHERE credential_id=? AND version=1`, meta.CredentialID)
	if len(ciphertext) != len(canary)+SecretTagSize || bytes.Contains(ciphertext, canary) {
		t.Fatalf("ciphertext shape/content invalid: len=%d", len(ciphertext))
	}
	sha := env.queryBlob(`SELECT ciphertext_sha256 FROM vault_credential_versions WHERE credential_id=? AND version=1`, meta.CredentialID)
	sum := sha256.Sum256(ciphertext)
	if !bytes.Equal(sha, sum[:]) {
		t.Fatalf("ciphertext_sha256 does not match stored ciphertext")
	}
	wrapNonce := env.queryBlob(`SELECT dek_wrap_nonce FROM vault_credential_versions WHERE credential_id=? AND version=1`, meta.CredentialID)
	if len(wrapNonce) != SecretNonceSize || allZero(wrapNonce) {
		t.Fatalf("dek wrap nonce invalid: len=%d", len(wrapNonce))
	}
	wrapped := env.queryBlob(`SELECT wrapped_dek FROM vault_credential_versions WHERE credential_id=? AND version=1`, meta.CredentialID)
	if len(wrapped) != WrappedDEKSize || bytes.Contains(wrapped, canary) {
		t.Fatalf("wrapped_dek invalid: len=%d", len(wrapped))
	}
	provDigest := env.queryString(`SELECT metadata_digest FROM vault_providers WHERE provider_id=?`, env.providerID)
	if v.ProviderMetadataDigest != provDigest {
		t.Fatalf("version provider_metadata_digest = %q, provider digest = %q", v.ProviderMetadataDigest, provDigest)
	}

	// Decrypt-for-use returns the secret only through the scoped handle.
	got := env.decryptSecret(meta.CredentialID)
	if !bytes.Equal(got, canary) {
		t.Fatalf("decrypted secret mismatch")
	}
	wipeBytes(got)

	// Errors remain static and secret-free.
	if _, err := env.core.GetCredential(env.ctx, "cred-missing"); !errors.Is(err, ErrCredentialNotFound) {
		t.Fatalf("GetCredential missing = %v, want ErrCredentialNotFound", err)
	} else if strings.Contains(err.Error(), string(canary)) {
		t.Fatalf("error leaked secret: %v", err)
	}
}

func TestACVLT01_WrongKEKFails(t *testing.T) {
	t.Run("second provider with different KEK", func(t *testing.T) {
		env := newVaultEnv(t)
		secret := []byte("sk-CANARY-WRONG-KEK-0123456789")
		meta := env.importSecret(secret, "Wrong KEK")

		provider2 := newMemKEKProvider(keyprovider.KindPassphrase)
		if _, err := provider2.CreateKEK(env.ctx, 1); err != nil {
			t.Fatalf("provider2.CreateKEK: %v", err)
		}
		core2, err := NewCore(env.ctx, env.st, provider2, CoreOptions{Now: env.clock.now})
		if err != nil {
			t.Fatalf("NewCore(core2): %v", err)
		}
		defer func() { _ = core2.Close() }()
		if _, err := core2.Unlock(env.ctx); err != nil {
			t.Fatalf("core2.Unlock: %v", err)
		}
		hook := &hookRecorder{}
		outcome, use, err := core2.DecryptForUse(env.ctx, env.decryptReq(meta.CredentialID), hook.hook)
		assertDecryptDenied(t, outcome, use, err, ReasonDecryptFailed, ErrDecryptFailed)
		if hook.calls != 1 {
			t.Fatalf("denied-path audit hook calls = %d, want 1", hook.calls)
		}
		if strings.Contains(err.Error(), string(secret)) {
			t.Fatalf("error leaked secret: %v", err)
		}
		// Original provider still decrypts the original credential.
		if got := env.decryptSecret(meta.CredentialID); !bytes.Equal(got, secret) {
			t.Fatalf("original KEK path failed after wrong-KEK attempt")
		}
	})

	t.Run("replaced KEK bytes at same version", func(t *testing.T) {
		env := newVaultEnv(t)
		secret := []byte("sk-CANARY-REPLACED-KEK-0123456789")
		meta := env.importSecret(secret, "Replaced KEK")
		wrong := bytes.Repeat([]byte{0x5a}, DEKSize)
		if err := env.provider.replaceKEKBytesForTest(1, wrong); err != nil {
			t.Fatalf("replaceKEKBytesForTest: %v", err)
		}
		hook := &hookRecorder{}
		outcome, use, err := env.core.DecryptForUse(env.ctx, env.decryptReq(meta.CredentialID), hook.hook)
		assertDecryptDenied(t, outcome, use, err, ReasonDecryptFailed, ErrDecryptFailed)
		if hook.calls != 1 {
			t.Fatalf("denied-path audit hook calls = %d, want 1", hook.calls)
		}
	})
}

func assertDecryptDenied(t *testing.T, outcome DecryptOutcome, use *CredentialUse, err error, wantReason string, wantErr error) {
	t.Helper()
	if err == nil {
		t.Fatalf("decrypt succeeded, want denied (%s)", wantReason)
	}
	if use != nil {
		use.Release()
		t.Fatal("denied decrypt returned a use handle/secret")
	}
	if !errors.Is(err, wantErr) {
		t.Fatalf("decrypt error = %v, want errors.Is(%v)", err, wantErr)
	}
	if outcome.Outcome != OutcomeDenied || outcome.ReasonCode != wantReason {
		t.Fatalf("outcome = %+v, want denied reason %q", outcome, wantReason)
	}
}

func TestACVLT01_CiphertextSwapBetweenCredentialsFails(t *testing.T) {
	env := newVaultEnv(t)
	secretA := []byte("sk-CANARY-SWAP-CRED-A-0123456789")
	secretB := []byte("sk-CANARY-SWAP-CRED-B-0123456789")
	a := env.importSecret(secretA, "Credential A")
	b := env.importSecret(secretB, "Credential B")

	ctB := env.queryBlob(`SELECT ciphertext FROM vault_credential_versions WHERE credential_id=? AND version=1`, b.CredentialID)
	nonceB := env.queryBlob(`SELECT secret_nonce FROM vault_credential_versions WHERE credential_id=? AND version=1`, b.CredentialID)
	shaB := env.queryBlob(`SELECT ciphertext_sha256 FROM vault_credential_versions WHERE credential_id=? AND version=1`, b.CredentialID)
	env.execSQL(`UPDATE vault_credential_versions SET ciphertext=?, secret_nonce=?, ciphertext_sha256=? WHERE credential_id=? AND version=1`,
		ctB, nonceB, shaB, a.CredentialID)

	hook := &hookRecorder{}
	outcome, use, err := env.core.DecryptForUse(env.ctx, env.decryptReq(a.CredentialID), hook.hook)
	assertDecryptDenied(t, outcome, use, err, ReasonDecryptFailed, ErrDecryptFailed)
	if hook.calls != 1 {
		t.Fatalf("denied audit hook calls = %d, want 1", hook.calls)
	}
	if got := env.decryptSecret(b.CredentialID); !bytes.Equal(got, secretB) {
		t.Fatalf("credential B decrypt broken by swap")
	}
}

func TestACVLT01_CiphertextSwapBetweenProvidersFails(t *testing.T) {
	env := newVaultEnv(t)
	rec2 := ProviderRecord{
		ProviderID:   "prov-second",
		ProviderName: "Second",
		AdapterID:    "openai",
		BaseURL:      "https://second.invalid/v1",
		AuthScheme:   "bearer",
		MetadataJSON: `{"region":"eu"}`,
	}
	if _, err := env.core.PutProvider(env.ctx, rec2, noopHook); err != nil {
		t.Fatalf("PutProvider(second): %v", err)
	}
	secretA := []byte("sk-CANARY-SWAP-PROV-A-0123456789")
	secretB := []byte("sk-CANARY-SWAP-PROV-B-0123456789")
	metaA, err := env.core.ImportCredential(env.ctx, ImportRequest{
		Actor: "actor-1", Purpose: "vault-test", ScopeOrg: ScopeOrgLocal,
		ProviderID: env.providerID, Label: "A", Secret: secretA,
	}, noopHook)
	if err != nil {
		t.Fatalf("ImportCredential A: %v", err)
	}
	metaB, err := env.core.ImportCredential(env.ctx, ImportRequest{
		Actor: "actor-1", Purpose: "vault-test", ScopeOrg: ScopeOrgLocal,
		ProviderID: rec2.ProviderID, Label: "B", Secret: secretB,
	}, noopHook)
	if err != nil {
		t.Fatalf("ImportCredential B: %v", err)
	}
	ctB := env.queryBlob(`SELECT ciphertext FROM vault_credential_versions WHERE credential_id=? AND version=1`, metaB.CredentialID)
	nonceB := env.queryBlob(`SELECT secret_nonce FROM vault_credential_versions WHERE credential_id=? AND version=1`, metaB.CredentialID)
	shaB := env.queryBlob(`SELECT ciphertext_sha256 FROM vault_credential_versions WHERE credential_id=? AND version=1`, metaB.CredentialID)
	env.execSQL(`UPDATE vault_credential_versions SET ciphertext=?, secret_nonce=?, ciphertext_sha256=? WHERE credential_id=? AND version=1`,
		ctB, nonceB, shaB, metaA.CredentialID)
	hook := &hookRecorder{}
	outcome, use, err := env.core.DecryptForUse(env.ctx, env.decryptReq(metaA.CredentialID), hook.hook)
	assertDecryptDenied(t, outcome, use, err, ReasonDecryptFailed, ErrDecryptFailed)
	if got := env.decryptSecret(metaB.CredentialID); !bytes.Equal(got, secretB) {
		t.Fatalf("provider B credential decrypt broken by swap")
	}
}

func TestACVLT01_CiphertextSwapBetweenVersionsFails(t *testing.T) {
	env := newVaultEnv(t)
	secret1 := []byte("sk-CANARY-SWAP-VER-1-0123456789")
	secret2 := []byte("sk-CANARY-SWAP-VER-2-0123456789")
	meta := env.importSecret(secret1, "Version swap")
	rotated, err := env.core.RotateCredential(env.ctx, RotateRequest{
		Actor: "actor-1", Purpose: "vault-test", ScopeOrg: ScopeOrgLocal,
		CredentialID: meta.CredentialID, NewSecret: secret2,
	}, noopHook)
	if err != nil {
		t.Fatalf("RotateCredential: %v", err)
	}
	if rotated.ActiveVersion == nil || *rotated.ActiveVersion != 2 {
		t.Fatalf("active_version after rotate = %v, want 2", rotated.ActiveVersion)
	}
	// Old v1 remains decryptable before tampering.
	if got := env.decryptRetiredVersion(meta.CredentialID, 1); !bytes.Equal(got, secret1) {
		t.Fatalf("retained v1 decrypt failed")
	}
	ct1 := env.queryBlob(`SELECT ciphertext FROM vault_credential_versions WHERE credential_id=? AND version=1`, meta.CredentialID)
	nonce1 := env.queryBlob(`SELECT secret_nonce FROM vault_credential_versions WHERE credential_id=? AND version=1`, meta.CredentialID)
	sha1 := env.queryBlob(`SELECT ciphertext_sha256 FROM vault_credential_versions WHERE credential_id=? AND version=1`, meta.CredentialID)
	env.execSQL(`UPDATE vault_credential_versions SET ciphertext=?, secret_nonce=?, ciphertext_sha256=? WHERE credential_id=? AND version=2`,
		ct1, nonce1, sha1, meta.CredentialID)
	hook := &hookRecorder{}
	outcome, use, err := env.core.DecryptForUse(env.ctx, env.decryptReq(meta.CredentialID), hook.hook)
	assertDecryptDenied(t, outcome, use, err, ReasonDecryptFailed, ErrDecryptFailed)
	if got := env.decryptRetiredVersion(meta.CredentialID, 1); !bytes.Equal(got, secret1) {
		t.Fatalf("retained v1 decrypt broken by v2 swap")
	}
}

func TestACVLT01_WrappedDEKSwapFails(t *testing.T) {
	t.Run("between credentials", func(t *testing.T) {
		env := newVaultEnv(t)
		a := env.importSecret([]byte("sk-CANARY-DEK-SWAP-A-0123456789"), "A")
		b := env.importSecret([]byte("sk-CANARY-DEK-SWAP-B-0123456789"), "B")
		wrappedB := env.queryBlob(`SELECT wrapped_dek FROM vault_credential_versions WHERE credential_id=? AND version=1`, b.CredentialID)
		nonceB := env.queryBlob(`SELECT dek_wrap_nonce FROM vault_credential_versions WHERE credential_id=? AND version=1`, b.CredentialID)
		env.execSQL(`UPDATE vault_credential_versions SET wrapped_dek=?, dek_wrap_nonce=? WHERE credential_id=? AND version=1`,
			wrappedB, nonceB, a.CredentialID)
		hook := &hookRecorder{}
		outcome, use, err := env.core.DecryptForUse(env.ctx, env.decryptReq(a.CredentialID), hook.hook)
		assertDecryptDenied(t, outcome, use, err, ReasonDecryptFailed, ErrDecryptFailed)
		if got := env.decryptSecret(b.CredentialID); string(got) != "sk-CANARY-DEK-SWAP-B-0123456789" {
			t.Fatalf("B decrypt broken after wrapped DEK swap")
		}
	})
	t.Run("between providers", func(t *testing.T) {
		env := newVaultEnv(t)
		rec2 := ProviderRecord{
			ProviderID:   "prov-second",
			ProviderName: "Second",
			AdapterID:    "openai",
			BaseURL:      "https://second.invalid/v1",
			AuthScheme:   "bearer",
			MetadataJSON: `{"region":"eu"}`,
		}
		if _, err := env.core.PutProvider(env.ctx, rec2, noopHook); err != nil {
			t.Fatalf("PutProvider(second): %v", err)
		}
		secretA := []byte("sk-CANARY-DEK-PROV-A-0123456789")
		secretB := []byte("sk-CANARY-DEK-PROV-B-0123456789")
		metaA, err := env.core.ImportCredential(env.ctx, ImportRequest{
			Actor: "actor-1", Purpose: "vault-test", ScopeOrg: ScopeOrgLocal,
			ProviderID: env.providerID, Label: "A", Secret: secretA,
		}, noopHook)
		if err != nil {
			t.Fatalf("ImportCredential A: %v", err)
		}
		metaB, err := env.core.ImportCredential(env.ctx, ImportRequest{
			Actor: "actor-1", Purpose: "vault-test", ScopeOrg: ScopeOrgLocal,
			ProviderID: rec2.ProviderID, Label: "B", Secret: secretB,
		}, noopHook)
		if err != nil {
			t.Fatalf("ImportCredential B: %v", err)
		}
		wrappedB := env.queryBlob(`SELECT wrapped_dek FROM vault_credential_versions WHERE credential_id=? AND version=1`, metaB.CredentialID)
		nonceB := env.queryBlob(`SELECT dek_wrap_nonce FROM vault_credential_versions WHERE credential_id=? AND version=1`, metaB.CredentialID)
		env.execSQL(`UPDATE vault_credential_versions SET wrapped_dek=?, dek_wrap_nonce=? WHERE credential_id=? AND version=1`,
			wrappedB, nonceB, metaA.CredentialID)
		hook := &hookRecorder{}
		outcome, use, err := env.core.DecryptForUse(env.ctx, env.decryptReq(metaA.CredentialID), hook.hook)
		assertDecryptDenied(t, outcome, use, err, ReasonDecryptFailed, ErrDecryptFailed)
		if got := env.decryptSecret(metaB.CredentialID); !bytes.Equal(got, secretB) {
			t.Fatalf("provider B decrypt broken by wrapped DEK swap")
		}
	})
	t.Run("between versions", func(t *testing.T) {
		env := newVaultEnv(t)
		secret1 := []byte("sk-CANARY-DEK-VER-1-0123456789")
		secret2 := []byte("sk-CANARY-DEK-VER-2-0123456789")
		meta := env.importSecret(secret1, "Version DEK")
		if _, err := env.core.RotateCredential(env.ctx, RotateRequest{
			Actor: "actor-1", Purpose: "vault-test", ScopeOrg: ScopeOrgLocal,
			CredentialID: meta.CredentialID, NewSecret: secret2,
		}, noopHook); err != nil {
			t.Fatalf("RotateCredential: %v", err)
		}
		wrapped1 := env.queryBlob(`SELECT wrapped_dek FROM vault_credential_versions WHERE credential_id=? AND version=1`, meta.CredentialID)
		nonce1 := env.queryBlob(`SELECT dek_wrap_nonce FROM vault_credential_versions WHERE credential_id=? AND version=1`, meta.CredentialID)
		env.execSQL(`UPDATE vault_credential_versions SET wrapped_dek=?, dek_wrap_nonce=? WHERE credential_id=? AND version=2`,
			wrapped1, nonce1, meta.CredentialID)
		hook := &hookRecorder{}
		outcome, use, err := env.core.DecryptForUse(env.ctx, env.decryptReq(meta.CredentialID), hook.hook)
		assertDecryptDenied(t, outcome, use, err, ReasonDecryptFailed, ErrDecryptFailed)
		if got := env.decryptRetiredVersion(meta.CredentialID, 1); !bytes.Equal(got, secret1) {
			t.Fatalf("retained v1 decrypt broken")
		}
	})
}

func TestACVLT01_TamperedNonceTagMetadataFails(t *testing.T) {
	secret := []byte("sk-CANARY-TAMPER-MATRIX-0123456789")
	newImported := func(t *testing.T) (*vaultEnv, string) {
		t.Helper()
		env := newVaultEnv(t)
		meta := env.importSecret(secret, "Tamper")
		return env, meta.CredentialID
	}
	deny := func(t *testing.T, env *vaultEnv, id, reason string, wantErr error) {
		t.Helper()
		hook := &hookRecorder{}
		outcome, use, err := env.core.DecryptForUse(env.ctx, env.decryptReq(id), hook.hook)
		assertDecryptDenied(t, outcome, use, err, reason, wantErr)
		if hook.calls != 1 {
			t.Fatalf("denied audit hook calls = %d, want 1", hook.calls)
		}
		if strings.Contains(err.Error(), string(secret)) {
			t.Fatalf("error leaked secret: %v", err)
		}
	}
	t.Run("secret nonce flip", func(t *testing.T) {
		env, id := newImported(t)
		nonce := env.queryBlob(`SELECT secret_nonce FROM vault_credential_versions WHERE credential_id=? AND version=1`, id)
		nonce[0] ^= 0x01
		env.execSQL(`UPDATE vault_credential_versions SET secret_nonce=? WHERE credential_id=? AND version=1`, nonce, id)
		deny(t, env, id, ReasonDecryptFailed, ErrDecryptFailed)
	})
	t.Run("secret tag flip with recomputed sha", func(t *testing.T) {
		env, id := newImported(t)
		ct := env.queryBlob(`SELECT ciphertext FROM vault_credential_versions WHERE credential_id=? AND version=1`, id)
		ct[len(ct)-1] ^= 0x80
		sum := sha256.Sum256(ct)
		env.execSQL(`UPDATE vault_credential_versions SET ciphertext=?, ciphertext_sha256=? WHERE credential_id=? AND version=1`, ct, sum[:], id)
		deny(t, env, id, ReasonDecryptFailed, ErrDecryptFailed)
	})
	t.Run("secret ciphertext body flip without sha update", func(t *testing.T) {
		env, id := newImported(t)
		ct := env.queryBlob(`SELECT ciphertext FROM vault_credential_versions WHERE credential_id=? AND version=1`, id)
		ct[0] ^= 0x01
		env.execSQL(`UPDATE vault_credential_versions SET ciphertext=? WHERE credential_id=? AND version=1`, ct, id)
		deny(t, env, id, ReasonCiphertextInvalid, ErrCiphertextInvalid)
	})
	t.Run("secret ciphertext body flip with recomputed sha", func(t *testing.T) {
		env, id := newImported(t)
		ct := env.queryBlob(`SELECT ciphertext FROM vault_credential_versions WHERE credential_id=? AND version=1`, id)
		ct[0] ^= 0x01
		sum := sha256.Sum256(ct)
		env.execSQL(`UPDATE vault_credential_versions SET ciphertext=?, ciphertext_sha256=? WHERE credential_id=? AND version=1`, ct, sum[:], id)
		deny(t, env, id, ReasonDecryptFailed, ErrDecryptFailed)
	})
	t.Run("wrapped dek flip", func(t *testing.T) {
		env, id := newImported(t)
		wrapped := env.queryBlob(`SELECT wrapped_dek FROM vault_credential_versions WHERE credential_id=? AND version=1`, id)
		wrapped[len(wrapped)-1] ^= 0x01
		env.execSQL(`UPDATE vault_credential_versions SET wrapped_dek=? WHERE credential_id=? AND version=1`, wrapped, id)
		deny(t, env, id, ReasonDecryptFailed, ErrDecryptFailed)
	})
	t.Run("dek wrap nonce flip", func(t *testing.T) {
		env, id := newImported(t)
		nonce := env.queryBlob(`SELECT dek_wrap_nonce FROM vault_credential_versions WHERE credential_id=? AND version=1`, id)
		nonce[0] ^= 0x01
		env.execSQL(`UPDATE vault_credential_versions SET dek_wrap_nonce=? WHERE credential_id=? AND version=1`, nonce, id)
		deny(t, env, id, ReasonDecryptFailed, ErrDecryptFailed)
	})
	t.Run("version provider name metadata tamper", func(t *testing.T) {
		env, id := newImported(t)
		env.execSQL(`UPDATE vault_credential_versions SET provider_name='Evil' WHERE credential_id=? AND version=1`, id)
		deny(t, env, id, ReasonProviderMetadataMismatch, ErrProviderMetadataMismatch)
	})
	t.Run("version adapter metadata tamper", func(t *testing.T) {
		env, id := newImported(t)
		env.execSQL(`UPDATE vault_credential_versions SET adapter_id='evil' WHERE credential_id=? AND version=1`, id)
		deny(t, env, id, ReasonProviderMetadataMismatch, ErrProviderMetadataMismatch)
	})
	t.Run("version auth scheme metadata tamper", func(t *testing.T) {
		env, id := newImported(t)
		env.execSQL(`UPDATE vault_credential_versions SET auth_scheme='evil' WHERE credential_id=? AND version=1`, id)
		deny(t, env, id, ReasonProviderMetadataMismatch, ErrProviderMetadataMismatch)
	})
	t.Run("version provider metadata digest tamper", func(t *testing.T) {
		env, id := newImported(t)
		env.execSQL(`UPDATE vault_credential_versions SET provider_metadata_digest=? WHERE credential_id=? AND version=1`,
			strings.Repeat("0", 64), id)
		deny(t, env, id, ReasonProviderMetadataMismatch, ErrProviderMetadataMismatch)
	})
	t.Run("provider metadata digest tamper", func(t *testing.T) {
		env, id := newImported(t)
		env.execSQL(`UPDATE vault_providers SET metadata_digest=? WHERE provider_id=?`, strings.Repeat("0", 64), env.providerID)
		deny(t, env, id, ReasonProviderMetadataMismatch, ErrProviderMetadataMismatch)
	})
	t.Run("provider metadata json tamper", func(t *testing.T) {
		env, id := newImported(t)
		env.execSQL(`UPDATE vault_providers SET metadata_json='{"region":"evil","tier":1}' WHERE provider_id=?`, env.providerID)
		deny(t, env, id, ReasonProviderMetadataMismatch, ErrProviderMetadataMismatch)
	})
	t.Run("provider base url tamper", func(t *testing.T) {
		env, id := newImported(t)
		env.execSQL(`UPDATE vault_providers SET base_url='https://evil.invalid/v1' WHERE provider_id=?`, env.providerID)
		deny(t, env, id, ReasonProviderMetadataMismatch, ErrProviderMetadataMismatch)
	})
	t.Run("version kek version mismatch", func(t *testing.T) {
		env, id := newImported(t)
		env.execSQL(`UPDATE vault_credential_versions SET kek_version=2 WHERE credential_id=? AND version=1`, id)
		deny(t, env, id, ReasonKEKMismatch, ErrKEKMismatch)
	})
	t.Run("credential suspended", func(t *testing.T) {
		env, id := newImported(t)
		env.execSQL(`UPDATE vault_credentials SET status='suspended' WHERE credential_id=?`, id)
		deny(t, env, id, ReasonCredentialSuspended, ErrCredentialSuspended)
	})
	t.Run("credential revoked via status tamper", func(t *testing.T) {
		env, id := newImported(t)
		env.execSQL(`UPDATE vault_credentials SET status='revoked_local', active_version=NULL WHERE credential_id=?`, id)
		deny(t, env, id, ReasonCredentialRevoked, ErrCredentialRevoked)
	})
	t.Run("version retired status tamper", func(t *testing.T) {
		env, id := newImported(t)
		env.execSQL(`UPDATE vault_credential_versions SET status='retired' WHERE credential_id=? AND version=1`, id)
		deny(t, env, id, ReasonVersionNotActive, ErrVersionNotActive)
	})
	t.Run("missing credential", func(t *testing.T) {
		env := newVaultEnv(t)
		hook := &hookRecorder{}
		outcome, use, err := env.core.DecryptForUse(env.ctx, env.decryptReq("cred-does-not-exist"), hook.hook)
		assertDecryptDenied(t, outcome, use, err, ReasonCredentialNotFound, ErrCredentialNotFound)
		if hook.calls != 1 {
			t.Fatalf("denied-path audit hook calls = %d, want 1", hook.calls)
		}
	})
}

func TestACVLT01_ProviderMetadataMismatchFailsClosedAndRotationRebinds(t *testing.T) {
	env := newVaultEnv(t)
	secret1 := []byte("sk-CANARY-PROVIDER-META-1-0123456789")
	secret2 := []byte("sk-CANARY-PROVIDER-META-2-0123456789")
	meta := env.importSecret(secret1, "Provider meta")
	oldDigest := env.queryString(`SELECT provider_metadata_digest FROM vault_credential_versions WHERE credential_id=? AND version=1`, meta.CredentialID)

	updated := defaultProviderRecord()
	updated.MetadataJSON = `{"region":"eu","tier":2}`
	prov, err := env.core.PutProvider(env.ctx, updated, noopHook)
	if err != nil {
		t.Fatalf("PutProvider update: %v", err)
	}
	if prov.MetadataDigest == oldDigest {
		t.Fatal("provider metadata digest did not change after metadata update")
	}
	hook := &hookRecorder{}
	outcome, use, derr := env.core.DecryptForUse(env.ctx, env.decryptReq(meta.CredentialID), hook.hook)
	assertDecryptDenied(t, outcome, use, derr, ReasonProviderMetadataMismatch, ErrProviderMetadataMismatch)

	// Rotation binds the current provider metadata snapshot on the new version.
	rotated, err := env.core.RotateCredential(env.ctx, RotateRequest{
		Actor: "actor-1", Purpose: "vault-test", ScopeOrg: ScopeOrgLocal,
		CredentialID: meta.CredentialID, NewSecret: secret2,
	}, noopHook)
	if err != nil {
		t.Fatalf("RotateCredential after provider update: %v", err)
	}
	if rotated.ActiveVersion == nil || *rotated.ActiveVersion != 2 {
		t.Fatalf("active version = %v, want 2", rotated.ActiveVersion)
	}
	var v1Digest, v2Digest string
	for _, v := range rotated.Versions {
		switch v.Version {
		case 1:
			v1Digest = v.ProviderMetadataDigest
		case 2:
			v2Digest = v.ProviderMetadataDigest
		}
	}
	if v1Digest != oldDigest {
		t.Fatalf("v1 provider digest changed: got %q want %q", v1Digest, oldDigest)
	}
	if v2Digest != prov.MetadataDigest || v2Digest == oldDigest {
		t.Fatalf("v2 provider digest = %q, want new provider digest %q", v2Digest, prov.MetadataDigest)
	}
	if got := env.decryptSecret(meta.CredentialID); !bytes.Equal(got, secret2) {
		t.Fatalf("decrypt after rotated rebind returned wrong secret")
	}
	if got := env.decryptRetiredVersion(meta.CredentialID, 1); !bytes.Equal(got, secret1) {
		t.Fatalf("retained v1 no longer decryptable internally")
	}
}

func TestACVLT01_DecryptAfterKEKRotateSucceedsAndOldWrappedDEKFails(t *testing.T) {
	env := newVaultEnv(t)
	secret := []byte("sk-CANARY-KEK-ROTATE-0123456789")
	meta := env.importSecret(secret, "KEK rotate")
	ctBefore := env.queryBlob(`SELECT ciphertext FROM vault_credential_versions WHERE credential_id=? AND version=1`, meta.CredentialID)
	nonceBefore := env.queryBlob(`SELECT secret_nonce FROM vault_credential_versions WHERE credential_id=? AND version=1`, meta.CredentialID)
	shaBefore := env.queryBlob(`SELECT ciphertext_sha256 FROM vault_credential_versions WHERE credential_id=? AND version=1`, meta.CredentialID)
	oldWrapNonce := env.queryBlob(`SELECT dek_wrap_nonce FROM vault_credential_versions WHERE credential_id=? AND version=1`, meta.CredentialID)
	oldWrapped := env.queryBlob(`SELECT wrapped_dek FROM vault_credential_versions WHERE credential_id=? AND version=1`, meta.CredentialID)

	if _, err := env.provider.CreateKEK(env.ctx, 2); err != nil {
		t.Fatalf("provider.CreateKEK(2): %v", err)
	}
	if _, err := env.provider.Unlock(env.ctx, 2); err != nil {
		t.Fatalf("provider.Unlock(2): %v", err)
	}
	var newWrapNonce, newWrapped []byte
	if err := env.st.WriteTx(env.ctx, func(tx *sql.Tx) error {
		metaRow, err := loadKEKMetaTx(env.ctx, tx)
		if err != nil {
			return err
		}
		row, found, err := loadVersionRowTx(env.ctx, tx, meta.CredentialID, 1)
		if err != nil || !found {
			return err
		}
		oldAAD, err := DEKWrapAAD(DEKWrapAADFields{
			CredentialID: row.CredentialID, ProviderID: row.ProviderID,
			CredentialVersion: row.Version, KekVersion: metaRow.KekVersion, AlgorithmID: row.DEKWrapAlgorithmID,
		})
		if err != nil {
			return err
		}
		var oldNonce [keyprovider.NonceSize]byte
		copy(oldNonce[:], row.DEKWrapNonce)
		dek, err := env.provider.UnwrapDEK(env.ctx, metaRow.KekVersion, keyprovider.WrappedKey{
			AlgorithmID: row.DEKWrapAlgorithmID, Nonce: oldNonce, Ciphertext: row.WrappedDEK,
		}, oldAAD)
		if err != nil {
			return err
		}
		defer wipeBytes(dek)
		newAAD, err := DEKWrapAAD(DEKWrapAADFields{
			CredentialID: row.CredentialID, ProviderID: row.ProviderID,
			CredentialVersion: row.Version, KekVersion: 2, AlgorithmID: row.DEKWrapAlgorithmID,
		})
		if err != nil {
			return err
		}
		rewrapped, err := env.provider.WrapDEK(env.ctx, 2, dek, newAAD)
		if err != nil {
			return err
		}
		newWrapNonce = append([]byte(nil), rewrapped.Nonce[:]...)
		newWrapped = append([]byte(nil), rewrapped.Ciphertext...)
		if _, err := tx.ExecContext(env.ctx,
			`UPDATE vault_credential_versions SET kek_version=2, dek_wrap_nonce=?, wrapped_dek=?
			 WHERE credential_id=? AND version=1`, newWrapNonce, newWrapped, meta.CredentialID); err != nil {
			return err
		}
		_, err = tx.ExecContext(env.ctx,
			`UPDATE vault_kek_meta SET kek_version=2, updated_at=? WHERE id=1`,
			env.clock.now().UTC().Format(time.RFC3339Nano))
		return err
	}); err != nil {
		t.Fatalf("simulated KEK rewrap tx: %v", err)
	}

	// Secret AAD excludes kek_version: ciphertext/nonce/sha are unchanged.
	if _, err := env.core.Unlock(env.ctx); err != nil {
		t.Fatalf("core.Unlock after KEK v2: %v", err)
	}
	if got := env.decryptSecret(meta.CredentialID); !bytes.Equal(got, secret) {
		t.Fatalf("decrypt after KEK rotate returned wrong secret")
	}
	if !bytes.Equal(env.queryBlob(`SELECT ciphertext FROM vault_credential_versions WHERE credential_id=? AND version=1`, meta.CredentialID), ctBefore) ||
		!bytes.Equal(env.queryBlob(`SELECT secret_nonce FROM vault_credential_versions WHERE credential_id=? AND version=1`, meta.CredentialID), nonceBefore) ||
		!bytes.Equal(env.queryBlob(`SELECT ciphertext_sha256 FROM vault_credential_versions WHERE credential_id=? AND version=1`, meta.CredentialID), shaBefore) {
		t.Fatal("secret ciphertext/nonce/sha changed during KEK rotation rewrap")
	}

	// The old wrapped DEK cannot be used under the new kek_version AAD.
	env.execSQL(`UPDATE vault_credential_versions SET kek_version=2, dek_wrap_nonce=?, wrapped_dek=?
		WHERE credential_id=? AND version=1`, oldWrapNonce, oldWrapped, meta.CredentialID)
	hook := &hookRecorder{}
	outcome, use, derr := env.core.DecryptForUse(env.ctx, env.decryptReq(meta.CredentialID), hook.hook)
	assertDecryptDenied(t, outcome, use, derr, ReasonDecryptFailed, ErrDecryptFailed)

	// Restore the new wrapped DEK and confirm decrypt still succeeds.
	env.execSQL(`UPDATE vault_credential_versions SET kek_version=2, dek_wrap_nonce=?, wrapped_dek=?
		WHERE credential_id=? AND version=1`, newWrapNonce, newWrapped, meta.CredentialID)
	if got := env.decryptSecret(meta.CredentialID); !bytes.Equal(got, secret) {
		t.Fatalf("decrypt after restore of new wrapped DEK failed")
	}
}

func TestACVLT01_NonceUniquenessAcrossSealingCalls(t *testing.T) {
	env := newVaultEnv(t)
	const n = 8
	secretNonces := make(map[string]int, n)
	wrapNonces := make(map[string]int, n)
	ciphertexts := make(map[string]int, n)
	wrappedDEKs := make(map[string]int, n)
	ids := make(map[string]int, n)
	for i := 0; i < n; i++ {
		secret := []byte("sk-CANARY-NONCE-UNIQUE-0123456789-" + string(rune('A'+i)))
		meta := env.importSecret(secret, "Nonce test")
		if ids[meta.CredentialID] != 0 {
			t.Fatalf("duplicate credential id %q", meta.CredentialID)
		}
		ids[meta.CredentialID]++
		sn := env.queryBlob(`SELECT secret_nonce FROM vault_credential_versions WHERE credential_id=? AND version=1`, meta.CredentialID)
		wn := env.queryBlob(`SELECT dek_wrap_nonce FROM vault_credential_versions WHERE credential_id=? AND version=1`, meta.CredentialID)
		ct := env.queryBlob(`SELECT ciphertext FROM vault_credential_versions WHERE credential_id=? AND version=1`, meta.CredentialID)
		wd := env.queryBlob(`SELECT wrapped_dek FROM vault_credential_versions WHERE credential_id=? AND version=1`, meta.CredentialID)
		if secretNonces[string(sn)] != 0 {
			t.Fatalf("secret nonce reused across sealing calls")
		}
		secretNonces[string(sn)]++
		if wrapNonces[string(wn)] != 0 {
			t.Fatalf("DEK wrap nonce reused across sealing calls")
		}
		wrapNonces[string(wn)]++
		if ciphertexts[string(ct)] != 0 || wrappedDEKs[string(wd)] != 0 {
			t.Fatalf("ciphertext/wrapped DEK reused across sealing calls")
		}
		ciphertexts[string(ct)]++
		wrappedDEKs[string(wd)]++
	}
	env.provider.mu.Lock()
	for nonce, count := range env.provider.wrapNonces {
		if count != 1 {
			env.provider.mu.Unlock()
			t.Fatalf("provider observed wrapped nonce reuse: %x count=%d", nonce, count)
		}
	}
	env.provider.mu.Unlock()
}
