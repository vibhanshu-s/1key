package audit

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func t018VectorHeader() wrappedRootHeader {
	salt := make([]byte, 16)
	for i := range salt {
		salt[i] = byte(i)
	}
	return wrappedRootHeader{
		FormatVersion: 1,
		ItemPurpose:   RootItemPurpose,
		RootLineage:   "lineage-vector-1",
		AlgorithmID:   AlgorithmAES256GCM,
		KDF: wrappedRootKDF{
			ID:          Argon2idAlgorithm,
			Version:     Argon2idVersionValue,
			Salt:        salt,
			MemoryKiB:   65536,
			Time:        3,
			Parallelism: 1,
		},
	}
}

func TestT018ProviderInfoHonestLabels(t *testing.T) {
	valid := []ProviderInfo{
		{Kind: ProviderKindOSStore, ProtectionLevel: ProtectionLevelOSStore},
		{Kind: ProviderKindPassphrase, ProtectionLevel: ProtectionLevelPassphrase},
	}
	for _, info := range valid {
		if err := info.Validate(); err != nil {
			t.Errorf("Validate(%+v): %v", info, err)
		}
	}
	if ProtectionLevelOSStore != "OS credential store (software-managed)" {
		t.Errorf("ProtectionLevelOSStore = %q", ProtectionLevelOSStore)
	}
	if ProtectionLevelPassphrase != "passphrase (Argon2id)" {
		t.Errorf("ProtectionLevelPassphrase = %q", ProtectionLevelPassphrase)
	}
	if ProviderKindOSStore.String() != "os-store" || ProviderKindPassphrase.String() != "passphrase" {
		t.Errorf("provider kind strings = %q, %q", ProviderKindOSStore, ProviderKindPassphrase)
	}
	bad := []ProviderInfo{
		{},
		{Kind: "hardware-backed", ProtectionLevel: "hardware-backed"},
		{Kind: ProviderKindOSStore, ProtectionLevel: "hardware-backed"},
		{Kind: ProviderKindOSStore, ProtectionLevel: ProtectionLevelPassphrase},
		{Kind: ProviderKindPassphrase, ProtectionLevel: ProtectionLevelOSStore},
		{Kind: ProviderKindPassphrase, ProtectionLevel: "TPM"},
		{Kind: ProviderKindPassphrase, ProtectionLevel: ""},
		{Kind: "os-store ", ProtectionLevel: ProtectionLevelOSStore},
	}
	for _, info := range bad {
		err := info.Validate()
		if err == nil {
			t.Errorf("Validate(%+v) accepted invalid/honest-label violation", info)
			continue
		}
		if !errors.Is(err, ErrProviderFailed) {
			t.Errorf("Validate(%+v) error = %v, want ErrProviderFailed", info, err)
		}
	}
}

func TestT018PassphraseRootPaths(t *testing.T) {
	dir := t.TempDir()
	p, err := PassphraseRootItemPath(dir)
	if err != nil {
		t.Fatalf("PassphraseRootItemPath: %v", err)
	}
	want := filepath.Join(dir, "keys", "audit-root.v1.json")
	if p != want {
		t.Errorf("PassphraseRootItemPath = %q, want %q", p, want)
	}
	kdir, err := KeyItemsDirPath(dir)
	if err != nil {
		t.Fatalf("KeyItemsDirPath: %v", err)
	}
	if kdir != filepath.Join(dir, "keys") {
		t.Errorf("KeyItemsDirPath = %q", kdir)
	}
	// Distinct from the ADR-007 passphrase-wrapped vault KEK key item.
	if filepath.Base(p) == VaultKEKItemFileName {
		t.Errorf("audit root item file reuses vault KEK filename %q", VaultKEKItemFileName)
	}
	if VaultKEKItemFileName != "vault-kek.v1.json" {
		t.Errorf("VaultKEKItemFileName = %q", VaultKEKItemFileName)
	}
	for _, bad := range []string{"", "   ", "a\x00b"} {
		if _, err := PassphraseRootItemPath(bad); err == nil {
			t.Errorf("PassphraseRootItemPath(%q) accepted", bad)
		}
		if _, err := KeyItemsDirPath(bad); err == nil {
			t.Errorf("KeyItemsDirPath(%q) accepted", bad)
		}
	}
}

func TestT018PassphraseProviderConstructorAndProbe(t *testing.T) {
	dir := t.TempDir()
	kdf := t018TestKDF{}
	if _, err := NewPassphraseRootProvider("", []byte("pass")); err == nil {
		t.Error("constructor accepted empty data dir")
	}
	if _, err := NewPassphraseRootProvider(dir, nil); err == nil {
		t.Error("constructor accepted empty passphrase")
	}
	if _, err := newPassphraseRootProviderWithKDF(dir, []byte("pass"), nil); err == nil {
		t.Error("constructor accepted nil KDF")
	}
	if _, err := newPassphraseRootProviderWithKDF(dir, []byte("pass"), t018TestKDF{alg: "PBKDF2"}); err == nil {
		t.Error("constructor accepted non-Argon2id KDF algorithm")
	}
	if _, err := newPassphraseRootProviderWithKDF(dir, []byte("pass"), t018TestKDF{version: 16}); err == nil {
		t.Error("constructor accepted wrong Argon2id version")
	}

	pass := []byte("CANARY-PASSPHRASE-018-do-not-leak")
	p, err := newPassphraseRootProviderWithKDF(dir, pass, kdf)
	if err != nil {
		t.Fatalf("newPassphraseRootProviderWithKDF: %v", err)
	}
	ctx := context.Background()
	info, err := p.Probe(ctx)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if info.Kind != ProviderKindPassphrase || info.ProtectionLevel != ProtectionLevelPassphrase {
		t.Errorf("Probe info = %+v", info)
	}
	if err := info.Validate(); err != nil {
		t.Errorf("Probe info invalid: %v", err)
	}
	// Mutating the caller's passphrase slice after construction must not
	// affect the provider (it must have copied the secret).
	pass[0] ^= 0xff
	if err := p.CreateRoot(ctx, RootRecord{RootLineage: "lineage-1", Root: bytes.Repeat([]byte{0x42}, 32)}); err != nil {
		t.Fatalf("CreateRoot after caller passphrase mutation: %v", err)
	}
	if _, err := p.LoadRoot(ctx); err != nil {
		t.Fatalf("LoadRoot: %v", err)
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := p.Probe(canceled); err == nil {
		t.Error("Probe accepted canceled context")
	}
	if err := p.CreateRoot(canceled, RootRecord{RootLineage: "lineage-2", Root: bytes.Repeat([]byte{1}, 32)}); err == nil {
		t.Error("CreateRoot accepted canceled context")
	}
	if _, err := p.LoadRoot(canceled); err == nil {
		t.Error("LoadRoot accepted canceled context")
	}
	if err := p.ReplaceRoot(canceled, RootRecord{RootLineage: "lineage-2", Root: bytes.Repeat([]byte{1}, 32)}); err == nil {
		t.Error("ReplaceRoot accepted canceled context")
	}
}

func TestT018WrappedRootFormatVectors(t *testing.T) {
	header := t018VectorHeader()
	gotHeader, err := canonicalWrappedRootHeader(header)
	if err != nil {
		t.Fatalf("canonicalWrappedRootHeader: %v", err)
	}
	wantHeader := `{"format_version":1,"item_purpose":"audit_root","root_lineage":"lineage-vector-1","algorithm_id":"AES-256-GCM","kdf":{"id":"Argon2id","version":19,"salt":"AAECAwQFBgcICQoLDA0ODw==","memory_kib":65536,"time":3,"parallelism":1}}`
	if string(gotHeader) != wantHeader {
		t.Errorf("canonical header = %s, want %s", gotHeader, wantHeader)
	}
	// The canonical header is the AES-256-GCM AAD: exact bytes.
	aad := gotHeader
	root := t018VectorRoot()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(32 + i)
	}
	nonce := make([]byte, 12)
	for i := range nonce {
		nonce[i] = byte(0xa0 + i)
	}
	ct, err := sealWrappedRootCiphertext(key, root, nonce, aad)
	if err != nil {
		t.Fatalf("sealWrappedRootCiphertext: %v", err)
	}
	wantCT := "7e3da637c0d286ada921a7b12a5078a9816ed31428a13035178bd1e2cf7bb1e713ecf82a91a058b22bcde402637547a2"
	if hex.EncodeToString(ct) != wantCT {
		t.Errorf("ciphertext vector = %s, want %s", hex.EncodeToString(ct), wantCT)
	}
	if len(ct) != 48 {
		t.Errorf("ciphertext length = %d, want 48", len(ct))
	}

	createdAt := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	itemBytes, err := encodeWrappedRootItem(header, nonce, ct, createdAt)
	if err != nil {
		t.Fatalf("encodeWrappedRootItem: %v", err)
	}
	wantItem := `{"format_version":1,"item_purpose":"audit_root","root_lineage":"lineage-vector-1","algorithm_id":"AES-256-GCM","kdf":{"id":"Argon2id","version":19,"salt":"AAECAwQFBgcICQoLDA0ODw==","memory_kib":65536,"time":3,"parallelism":1},"nonce":"oKGio6Slpqeoqaqr","ciphertext":"fj2mN8DShq2pIaexKlB4qYFu0xQooTA1F4vR4s97secT7PgqkaBYsivN5AJjdUei","created_at":"2026-12-16T00:00:00Z","provider_kind":"passphrase","protection_level":"passphrase (Argon2id)"}`
	if string(itemBytes) != wantItem {
		t.Errorf("encoded wrapped root item = %s, want %s", itemBytes, wantItem)
	}

	// Invalid helper inputs fail closed.
	if _, err := sealWrappedRootCiphertext(make([]byte, 31), root, nonce, aad); err == nil {
		t.Errorf("seal accepted short key")
	}
	if _, err := sealWrappedRootCiphertext(key, make([]byte, 33), nonce, aad); err == nil {
		t.Errorf("seal accepted wrong root length")
	}
	if _, err := sealWrappedRootCiphertext(key, root, make([]byte, 11), aad); err == nil {
		t.Errorf("seal accepted short nonce")
	}
	if _, err := encodeWrappedRootItem(header, make([]byte, 11), ct, createdAt); err == nil {
		t.Errorf("encode accepted short nonce")
	}
	if _, err := encodeWrappedRootItem(header, nonce, ct, time.Time{}); err == nil {
		t.Errorf("encode accepted zero created_at")
	}
}

func TestT018PassphraseProviderCreateLoadFileFormat(t *testing.T) {
	dir := t.TempDir()
	pass := []byte("CANARY-PASSPHRASE-provider-test")
	root := bytes.Repeat([]byte{0x5a}, 32)
	p, err := newPassphraseRootProviderWithKDF(dir, pass, t018TestKDF{})
	if err != nil {
		t.Fatalf("newPassphraseRootProviderWithKDF: %v", err)
	}
	ctx := context.Background()
	rec := RootRecord{RootLineage: "lineage-1", Root: root}
	if err := p.CreateRoot(ctx, rec); err != nil {
		t.Fatalf("CreateRoot: %v", err)
	}

	path, _ := PassphraseRootItemPath(dir)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read wrapped root item: %v", err)
	}
	// No plaintext key/passphrase material anywhere in the item file.
	for name, secret := range map[string][]byte{
		"root":       root,
		"passphrase": pass,
	} {
		if bytes.Contains(raw, secret) {
			t.Errorf("wrapped root file contains plaintext %s bytes", name)
		}
		if bytes.Contains(raw, []byte(base64.StdEncoding.EncodeToString(secret))) {
			t.Errorf("wrapped root file contains base64 %s", name)
		}
		if bytes.Contains(raw, []byte(hex.EncodeToString(secret))) {
			t.Errorf("wrapped root file contains hex %s", name)
		}
	}

	var item map[string]any
	if err := json.Unmarshal(raw, &item); err != nil {
		t.Fatalf("item is not JSON: %v", err)
	}
	if item["format_version"].(float64) != 1 ||
		item["item_purpose"] != RootItemPurpose ||
		item["root_lineage"] != "lineage-1" ||
		item["algorithm_id"] != AlgorithmAES256GCM ||
		item["provider_kind"] != "passphrase" ||
		item["protection_level"] != ProtectionLevelPassphrase {
		t.Errorf("unexpected item metadata: %v", item)
	}
	kdf := item["kdf"].(map[string]any)
	if kdf["id"] != Argon2idAlgorithm || kdf["version"].(float64) != 19 ||
		kdf["memory_kib"].(float64) < 65536 || kdf["time"].(float64) < 3 ||
		kdf["parallelism"].(float64) < 1 {
		t.Errorf("unexpected KDF params: %v", kdf)
	}
	salt, err := base64.StdEncoding.DecodeString(kdf["salt"].(string))
	if err != nil || len(salt) < 16 {
		t.Errorf("salt length/encoding invalid: len=%d err=%v", len(salt), err)
	}
	nonce, err := base64.StdEncoding.DecodeString(item["nonce"].(string))
	if err != nil || len(nonce) != 12 {
		t.Errorf("nonce length/encoding invalid: len=%d err=%v", len(nonce), err)
	}
	ct, err := base64.StdEncoding.DecodeString(item["ciphertext"].(string))
	if err != nil || len(ct) != 48 {
		t.Errorf("ciphertext length/encoding invalid: len=%d err=%v", len(ct), err)
	}
	if _, err := time.Parse(time.RFC3339Nano, item["created_at"].(string)); err != nil {
		t.Errorf("created_at is not RFC3339Nano: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat wrapped item: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("wrapped item mode = %04o, want 0600", perm)
		}
		dirInfo, err := os.Stat(filepath.Dir(path))
		if err != nil {
			t.Fatalf("stat key items dir: %v", err)
		}
		if perm := dirInfo.Mode().Perm(); perm != 0o700 {
			t.Errorf("key items dir mode = %04o, want 0700", perm)
		}
	}

	loaded, err := p.LoadRoot(ctx)
	if err != nil {
		t.Fatalf("LoadRoot: %v", err)
	}
	if loaded.RootLineage != rec.RootLineage || !bytes.Equal(loaded.Root, rec.Root) {
		t.Errorf("loaded root record differs")
	}
	// Returned secret must be a copy.
	loaded.Root[0] ^= 0xff
	again, err := p.LoadRoot(ctx)
	if err != nil || !bytes.Equal(again.Root, rec.Root) {
		t.Errorf("LoadRoot returned aliased secret or failed: %v", err)
	}

	// Creating again must fail closed and leave the existing item untouched.
	before, _ := os.ReadFile(path)
	if err := p.CreateRoot(ctx, RootRecord{RootLineage: "lineage-2", Root: bytes.Repeat([]byte{0x77}, 32)}); !errors.Is(err, ErrRootItemExists) {
		t.Errorf("second CreateRoot error = %v, want ErrRootItemExists", err)
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Errorf("failed CreateRoot mutated existing wrapped root item")
	}
}

func TestT018PassphraseProviderReplaceRootAndNonceUniqueness(t *testing.T) {
	dir := t.TempDir()
	p, err := newPassphraseRootProviderWithKDF(dir, []byte("passphrase-1"), t018TestKDF{})
	if err != nil {
		t.Fatalf("newPassphraseRootProviderWithKDF: %v", err)
	}
	ctx := context.Background()
	root1 := bytes.Repeat([]byte{0x11}, 32)
	root2 := bytes.Repeat([]byte{0x22}, 32)
	if err := p.CreateRoot(ctx, RootRecord{RootLineage: "lineage-1", Root: root1}); err != nil {
		t.Fatalf("CreateRoot: %v", err)
	}
	path, _ := PassphraseRootItemPath(dir)
	readNonce := func() string {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read item: %v", err)
		}
		var item map[string]any
		if err := json.Unmarshal(raw, &item); err != nil {
			t.Fatalf("unmarshal item: %v", err)
		}
		return item["nonce"].(string)
	}
	n1 := readNonce()
	if err := p.ReplaceRoot(ctx, RootRecord{RootLineage: "lineage-2", Root: root2}); err != nil {
		t.Fatalf("ReplaceRoot: %v", err)
	}
	n2 := readNonce()
	if n1 == n2 {
		t.Errorf("nonce reused across wraps")
	}
	loaded, err := p.LoadRoot(ctx)
	if err != nil {
		t.Fatalf("LoadRoot after replace: %v", err)
	}
	if loaded.RootLineage != "lineage-2" || !bytes.Equal(loaded.Root, root2) {
		t.Errorf("LoadRoot returned old root after replace")
	}
	// Same root wrapped again must also use a fresh nonce.
	if err := p.ReplaceRoot(ctx, RootRecord{RootLineage: "lineage-2", Root: root2}); err != nil {
		t.Fatalf("ReplaceRoot second: %v", err)
	}
	n3 := readNonce()
	if n2 == n3 || n1 == n3 {
		t.Errorf("nonce reused across identical root replacement")
	}
	// Invalid records fail closed and leave item intact.
	for _, rec := range []RootRecord{
		{RootLineage: "", Root: root2},
		{RootLineage: "lineage-x", Root: make([]byte, 31)},
		{RootLineage: "lineage-x", Root: make([]byte, 33)},
		{RootLineage: string([]byte{0xff}), Root: root2},
	} {
		if err := p.ReplaceRoot(ctx, rec); err == nil {
			t.Errorf("ReplaceRoot accepted invalid record %+v", rec)
		}
	}
}

func TestT018PassphraseProviderFailClosedTampering(t *testing.T) {
	dir := t.TempDir()
	pass := []byte("CANARY-PASSPHRASE-tamper-test")
	root := bytes.Repeat([]byte{0x6b}, 32)
	p, err := newPassphraseRootProviderWithKDF(dir, pass, t018TestKDF{})
	if err != nil {
		t.Fatalf("newPassphraseRootProviderWithKDF: %v", err)
	}
	ctx := context.Background()
	if err := p.CreateRoot(ctx, RootRecord{RootLineage: "lineage-1", Root: root}); err != nil {
		t.Fatalf("CreateRoot: %v", err)
	}
	path, _ := PassphraseRootItemPath(dir)
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read original item: %v", err)
	}
	restore := func() {
		if err := os.WriteFile(path, original, 0o600); err != nil {
			t.Fatalf("restore item: %v", err)
		}
	}
	defer restore()

	// Wrong passphrase -> typed Locked, no fallback, no secret leak.
	wrong, err := newPassphraseRootProviderWithKDF(dir, []byte("wrong-CANARY-passphrase"), t018TestKDF{})
	if err != nil {
		t.Fatalf("wrong provider: %v", err)
	}
	if _, err := wrong.LoadRoot(ctx); !errors.Is(err, ErrProviderLocked) {
		t.Errorf("wrong passphrase error = %v, want ErrProviderLocked", err)
	} else {
		for _, secret := range []string{string(pass), string(root), base64.StdEncoding.EncodeToString(root), hex.EncodeToString(root), "wrong-CANARY-passphrase"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("wrong passphrase error leaked secret: %v", err)
			}
		}
	}

	// Mutate item helper: keep valid JSON; either parse rejection
	// (ErrWrappedRootInvalid) or AEAD/AAD rejection (ErrProviderLocked).
	mutate := func(t *testing.T, fn func(map[string]any)) error {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read item: %v", err)
		}
		var item map[string]any
		if err := json.Unmarshal(raw, &item); err != nil {
			t.Fatalf("unmarshal item: %v", err)
		}
		fn(item)
		out, err := json.Marshal(item)
		if err != nil {
			t.Fatalf("marshal item: %v", err)
		}
		if err := os.WriteFile(path, out, 0o600); err != nil {
			t.Fatalf("write tampered item: %v", err)
		}
		_, loadErr := p.LoadRoot(ctx)
		restore()
		return loadErr
	}

	expectFailClosed := func(t *testing.T, name string, err error, want ...error) {
		t.Helper()
		if err == nil {
			t.Errorf("%s: tampered wrapped root accepted", name)
			return
		}
		if len(want) > 0 && !t018ErrIsAny(err, want...) {
			t.Errorf("%s: error = %v, want one of %v", name, err, want)
		}
	}

	for _, tc := range []struct {
		name string
		fn   func(map[string]any)
		want []error
	}{
		{"ciphertext bit flip", func(m map[string]any) {
			ct, _ := base64.StdEncoding.DecodeString(m["ciphertext"].(string))
			ct[0] ^= 0x01
			m["ciphertext"] = base64.StdEncoding.EncodeToString(ct)
		}, []error{ErrProviderLocked}},
		{"nonce bit flip", func(m map[string]any) {
			nonce, _ := base64.StdEncoding.DecodeString(m["nonce"].(string))
			nonce[0] ^= 0x01
			m["nonce"] = base64.StdEncoding.EncodeToString(nonce)
		}, []error{ErrProviderLocked}},
		{"lineage AAD tamper", func(m map[string]any) { m["root_lineage"] = "lineage-attacker" }, []error{ErrProviderLocked}},
		{"salt AAD tamper", func(m map[string]any) {
			kdf := m["kdf"].(map[string]any)
			salt, _ := base64.StdEncoding.DecodeString(kdf["salt"].(string))
			salt[0] ^= 0x01
			kdf["salt"] = base64.StdEncoding.EncodeToString(salt)
		}, []error{ErrProviderLocked}},
		{"valid kdf param AAD tamper", func(m map[string]any) {
			m["kdf"].(map[string]any)["memory_kib"] = float64(131072)
		}, []error{ErrProviderLocked}},
		{"bad purpose", func(m map[string]any) { m["item_purpose"] = "vault_kek" }, []error{ErrWrappedRootInvalid}},
		{"bad format version", func(m map[string]any) { m["format_version"] = float64(2) }, []error{ErrWrappedRootInvalid}},
		{"bad algorithm", func(m map[string]any) { m["algorithm_id"] = "AES-128-GCM" }, []error{ErrWrappedRootInvalid}},
		{"bad kdf id", func(m map[string]any) { m["kdf"].(map[string]any)["id"] = "PBKDF2" }, []error{ErrWrappedRootInvalid}},
		{"bad kdf version", func(m map[string]any) { m["kdf"].(map[string]any)["version"] = float64(16) }, []error{ErrWrappedRootInvalid}},
		{"low memory", func(m map[string]any) { m["kdf"].(map[string]any)["memory_kib"] = float64(65535) }, []error{ErrWrappedRootInvalid}},
		{"low time", func(m map[string]any) { m["kdf"].(map[string]any)["time"] = float64(2) }, []error{ErrWrappedRootInvalid}},
		{"zero parallelism", func(m map[string]any) { m["kdf"].(map[string]any)["parallelism"] = float64(0) }, []error{ErrWrappedRootInvalid}},
		{"short salt", func(m map[string]any) {
			m["kdf"].(map[string]any)["salt"] = base64.StdEncoding.EncodeToString(make([]byte, 15))
		}, []error{ErrWrappedRootInvalid}},
		{"short nonce", func(m map[string]any) { m["nonce"] = base64.StdEncoding.EncodeToString(make([]byte, 11)) }, []error{ErrWrappedRootInvalid}},
		{"short ciphertext", func(m map[string]any) { m["ciphertext"] = base64.StdEncoding.EncodeToString(make([]byte, 47)) }, []error{ErrWrappedRootInvalid}},
		{"bad provider kind", func(m map[string]any) { m["provider_kind"] = "os-store" }, []error{ErrWrappedRootInvalid}},
		{"hardware protection claim", func(m map[string]any) { m["protection_level"] = "hardware-backed" }, []error{ErrWrappedRootInvalid}},
		{"unknown field", func(m map[string]any) { m["extra"] = true }, []error{ErrWrappedRootInvalid}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := mutate(t, tc.fn)
			expectFailClosed(t, tc.name, err, tc.want...)
		})
	}

	// Trailing data after JSON object.
	if err := os.WriteFile(path, append(append([]byte(nil), original...), []byte("{}")...), 0o600); err != nil {
		t.Fatalf("write trailing: %v", err)
	}
	if _, err := p.LoadRoot(ctx); !errors.Is(err, ErrWrappedRootInvalid) {
		t.Errorf("trailing data error = %v, want ErrWrappedRootInvalid", err)
	}
	restore()

	// Missing item -> typed NotFound.
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove item: %v", err)
	}
	if _, err := p.LoadRoot(ctx); !errors.Is(err, ErrProviderNotFound) {
		t.Errorf("missing item error = %v, want ErrProviderNotFound", err)
	}
}

func TestT018PassphraseProviderKDFErrorSanitizedAndSymlinkRejected(t *testing.T) {
	dir := t.TempDir()
	kdfErr := t018TestKDF{err: errors.New("kdf failure canary=" + canarySecret)}
	p, err := newPassphraseRootProviderWithKDF(dir, []byte("passphrase"), kdfErr)
	if err != nil {
		t.Fatalf("newPassphraseRootProviderWithKDF: %v", err)
	}
	ctx := context.Background()
	err = p.CreateRoot(ctx, RootRecord{RootLineage: "lineage-1", Root: bytes.Repeat([]byte{1}, 32)})
	if err == nil {
		t.Fatal("CreateRoot succeeded despite KDF failure")
	}
	if !errors.Is(err, ErrProviderFailed) {
		t.Errorf("KDF failure error = %v, want ErrProviderFailed", err)
	}
	if strings.Contains(err.Error(), canarySecret) {
		t.Errorf("KDF error leaked canary: %v", err)
	}
	path, _ := PassphraseRootItemPath(dir)
	if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("failed CreateRoot left a file at %s", path)
	}

	// Symlink target must be rejected (skip where symlink creation is not
	// permitted by the environment, e.g. unprivileged Windows).
	keysDir, _ := KeyItemsDirPath(dir)
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		t.Fatalf("mkdir keys: %v", err)
	}
	target := filepath.Join(dir, "elsewhere.json")
	if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Logf("symlink creation unavailable, skipping symlink assertion: %v", err)
		return
	}
	good, err := newPassphraseRootProviderWithKDF(dir, []byte("passphrase"), t018TestKDF{})
	if err != nil {
		t.Fatalf("newPassphraseRootProviderWithKDF: %v", err)
	}
	if _, err := good.LoadRoot(ctx); err == nil {
		t.Errorf("LoadRoot followed/reused symlinked wrapped root item")
	}
	if err := good.CreateRoot(ctx, RootRecord{RootLineage: "lineage-1", Root: bytes.Repeat([]byte{2}, 32)}); err == nil {
		t.Errorf("CreateRoot accepted pre-existing symlink at wrapped root path")
	}
}

func TestT018PassphraseProviderFileExcludedFromStoreFiles(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "1api.db")
	storeInitForTest(t, dbPath)
	st, err := storeOpenForTest(t, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	if err := Migrate(context.Background(), st); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	pass := []byte("CANARY-PASSPHRASE-exclusion-018")
	root := bytes.Repeat([]byte{0x7e}, 32)
	p, err := newPassphraseRootProviderWithKDF(dir, pass, t018TestKDF{})
	if err != nil {
		t.Fatalf("newPassphraseRootProviderWithKDF: %v", err)
	}
	if err := p.CreateRoot(context.Background(), RootRecord{RootLineage: "lineage-1", Root: root}); err != nil {
		t.Fatalf("CreateRoot: %v", err)
	}
	itemPath, _ := PassphraseRootItemPath(dir)
	itemRaw, err := os.ReadFile(itemPath)
	if err != nil {
		t.Fatalf("read item: %v", err)
	}
	secrets := [][]byte{root, pass, []byte(hex.EncodeToString(root)), []byte(base64.StdEncoding.EncodeToString(root))}
	// Wrapped item itself has no plaintext secret.
	for _, s := range secrets {
		if bytes.Contains(itemRaw, s) {
			t.Errorf("wrapped item file contains plaintext secret")
		}
	}
	// DB/WAL/SHM files must not contain plaintext root/passphrase/wrapping key
	// or the wrapped item bytes.
	for _, name := range []string{"1api.db", "1api.db-wal", "1api.db-shm"} {
		path := filepath.Join(dir, name)
		data, err := os.ReadFile(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			t.Fatalf("read %s: %v", name, err)
		}
		for _, s := range secrets {
			if bytes.Contains(data, s) {
				t.Errorf("%s contains plaintext secret/key material", name)
			}
		}
		if bytes.Contains(data, itemRaw) {
			t.Errorf("%s contains the wrapped audit-root item", name)
		}
	}
}
