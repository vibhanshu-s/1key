package vault

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func lpTest(field []byte) []byte {
	var l [8]byte
	binary.BigEndian.PutUint64(l[:], uint64(len(field)))
	out := append([]byte(nil), l[:]...)
	return append(out, field...)
}

func u64Test(v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return b[:]
}

func sampleSecretAADFields() SecretAADFields {
	return SecretAADFields{
		CredentialID:           "cred-00112233445566778899aabbccddeeff",
		ProviderID:             "prov-openai",
		ProviderName:           "OpenAI",
		AdapterID:              "openai",
		AuthScheme:             "bearer",
		ProviderMetadataDigest: strings.Repeat("ab", 32),
		CredentialVersion:      3,
		AlgorithmID:            AlgorithmAES256GCM,
	}
}

func sampleDEKWrapAADFields() DEKWrapAADFields {
	return DEKWrapAADFields{
		CredentialID:      "cred-00112233445566778899aabbccddeeff",
		ProviderID:        "prov-openai",
		CredentialVersion: 3,
		KekVersion:        2,
		AlgorithmID:       AlgorithmAES256GCM,
	}
}

func TestSecretAADGoldenVectorExcludesKekVersion(t *testing.T) {
	f := sampleSecretAADFields()
	got, err := SecretAAD(f)
	if err != nil {
		t.Fatalf("SecretAAD: %v", err)
	}
	var want []byte
	want = append(want, lpTest([]byte("1API-vault-secret-v1"))...)
	want = append(want, lpTest([]byte(f.CredentialID))...)
	want = append(want, lpTest([]byte(f.ProviderID))...)
	want = append(want, lpTest([]byte(f.ProviderName))...)
	want = append(want, lpTest([]byte(f.AdapterID))...)
	want = append(want, lpTest([]byte(f.AuthScheme))...)
	want = append(want, lpTest([]byte(f.ProviderMetadataDigest))...)
	want = append(want, u64Test(3)...)
	want = append(want, lpTest([]byte("AES-256-GCM"))...)
	if !bytes.Equal(got, want) {
		t.Fatalf("secret AAD mismatch\n got=%x\nwant=%x", got, want)
	}
	// SecretAADFields has no kek_version input; the bytes depend only on the
	// immutable per-version fields, so re-wrapping the DEK under a different
	// KEK version cannot change the secret AAD.
	again, err := SecretAAD(f)
	if err != nil {
		t.Fatalf("SecretAAD repeat: %v", err)
	}
	if !bytes.Equal(got, again) {
		t.Fatalf("secret AAD not deterministic")
	}
	// Permuting fields must change the AAD.
	mutations := []func(*SecretAADFields){
		func(x *SecretAADFields) { x.CredentialID = "cred-ffeeddccbbaa99887766554433221100" },
		func(x *SecretAADFields) { x.ProviderID = "prov-other" },
		func(x *SecretAADFields) { x.ProviderName = "Other" },
		func(x *SecretAADFields) { x.AdapterID = "other" },
		func(x *SecretAADFields) { x.AuthScheme = "x-api-key" },
		func(x *SecretAADFields) { x.ProviderMetadataDigest = strings.Repeat("cd", 32) },
		func(x *SecretAADFields) { x.CredentialVersion = 4 },
	}
	for i, mutate := range mutations {
		mf := f
		mutate(&mf)
		maad, err := SecretAAD(mf)
		if err != nil {
			t.Fatalf("SecretAAD mutation %d: %v", i, err)
		}
		if bytes.Equal(maad, got) {
			t.Errorf("secret AAD mutation %d did not change AAD", i)
		}
	}
	// Algorithm id is allowlisted.
	f.AlgorithmID = "AES-128-GCM"
	if _, err := SecretAAD(f); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("SecretAAD wrong algorithm = %v, want ErrInvalidInput", err)
	}
}

func TestDEKWrapAADGoldenVectorIncludesKekVersion(t *testing.T) {
	f := sampleDEKWrapAADFields()
	got, err := DEKWrapAAD(f)
	if err != nil {
		t.Fatalf("DEKWrapAAD: %v", err)
	}
	var want []byte
	want = append(want, lpTest([]byte("1API-vault-dek-wrap-v1"))...)
	want = append(want, lpTest([]byte(f.CredentialID))...)
	want = append(want, lpTest([]byte(f.ProviderID))...)
	want = append(want, u64Test(3)...)
	want = append(want, u64Test(2)...)
	want = append(want, lpTest([]byte("AES-256-GCM"))...)
	if !bytes.Equal(got, want) {
		t.Fatalf("DEK wrap AAD mismatch\n got=%x\nwant=%x", got, want)
	}
	changed := f
	changed.KekVersion = 3
	got2, err := DEKWrapAAD(changed)
	if err != nil {
		t.Fatalf("DEKWrapAAD changed kek version: %v", err)
	}
	if bytes.Equal(got, got2) {
		t.Fatal("DEK wrap AAD did not change when kek_version changed")
	}
	for _, mutate := range []func(*DEKWrapAADFields){
		func(x *DEKWrapAADFields) { x.CredentialID = "cred-ffeeddccbbaa99887766554433221100" },
		func(x *DEKWrapAADFields) { x.ProviderID = "prov-other" },
		func(x *DEKWrapAADFields) { x.CredentialVersion = 4 },
		func(x *DEKWrapAADFields) { x.KekVersion = 3 },
	} {
		mf := f
		mutate(&mf)
		maad, err := DEKWrapAAD(mf)
		if err != nil {
			t.Fatalf("DEKWrapAAD mutation: %v", err)
		}
		if bytes.Equal(maad, got) {
			t.Errorf("DEK wrap AAD mutation did not change AAD")
		}
	}
	f.AlgorithmID = "ChaCha20-Poly1305"
	if _, err := DEKWrapAAD(f); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("DEKWrapAAD wrong algorithm = %v, want ErrInvalidInput", err)
	}
}

func TestAADLengthPrefixIsUnambiguous(t *testing.T) {
	a := sampleSecretAADFields()
	a.CredentialID = "cred-12345678"
	a.ProviderID = "prov-abcd"
	b := sampleSecretAADFields()
	b.CredentialID = "cred-12345678prov-abcd"
	b.ProviderID = "prov-other"
	aadA, err := SecretAAD(a)
	if err != nil {
		t.Fatalf("SecretAAD(a): %v", err)
	}
	aadB, err := SecretAAD(b)
	if err != nil {
		t.Fatalf("SecretAAD(b): %v", err)
	}
	if bytes.Equal(aadA, aadB) {
		t.Fatal("length prefix allowed field-boundary collision")
	}
}

func TestAADRejectsInvalidInputs(t *testing.T) {
	base := sampleSecretAADFields()
	cases := []struct {
		name string
		f    SecretAADFields
	}{
		{"empty credential id", func() SecretAADFields { f := base; f.CredentialID = ""; return f }()},
		{"overlong credential id", func() SecretAADFields { f := base; f.CredentialID = strings.Repeat("a", 129); return f }()},
		{"invalid utf8 provider name", func() SecretAADFields { f := base; f.ProviderName = string([]byte{0xff, 0xfe}); return f }()},
		{"control char adapter", func() SecretAADFields { f := base; f.AdapterID = "open\nai"; return f }()},
		{"short digest", func() SecretAADFields { f := base; f.ProviderMetadataDigest = "abc"; return f }()},
		{"uppercase digest", func() SecretAADFields { f := base; f.ProviderMetadataDigest = strings.Repeat("AB", 32); return f }()},
		{"non-hex digest", func() SecretAADFields { f := base; f.ProviderMetadataDigest = strings.Repeat("zz", 32); return f }()},
		{"zero credential version", func() SecretAADFields { f := base; f.CredentialVersion = 0; return f }()},
		{"empty auth scheme", func() SecretAADFields { f := base; f.AuthScheme = ""; return f }()},
	}
	for _, tc := range cases {
		if _, err := SecretAAD(tc.f); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("SecretAAD(%s) = %v, want ErrInvalidInput", tc.name, err)
		}
	}
	wrapBase := sampleDEKWrapAADFields()
	wrapCases := []struct {
		name string
		f    DEKWrapAADFields
	}{
		{"zero credential version", func() DEKWrapAADFields { f := wrapBase; f.CredentialVersion = 0; return f }()},
		{"zero kek version", func() DEKWrapAADFields { f := wrapBase; f.KekVersion = 0; return f }()},
		{"bad provider id", func() DEKWrapAADFields { f := wrapBase; f.ProviderID = ""; return f }()},
		{"control credential id", func() DEKWrapAADFields { f := wrapBase; f.CredentialID = "cred\x00bad"; return f }()},
	}
	for _, tc := range wrapCases {
		if _, err := DEKWrapAAD(tc.f); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("DEKWrapAAD(%s) = %v, want ErrInvalidInput", tc.name, err)
		}
	}
}

func TestProviderMetadataDigestCanonicalization(t *testing.T) {
	canonical, err := CanonicalProviderMetadataJSON(` { "b" : 1, "a" : [ true, null, {"z":"x"} ] } `)
	if err != nil {
		t.Fatalf("CanonicalProviderMetadataJSON: %v", err)
	}
	if canonical != `{"a":[true,null,{"z":"x"}],"b":1}` {
		t.Fatalf("canonical metadata = %q", canonical)
	}
	d1, err := ComputeProviderMetadataDigest("OpenAI", "openai", "https://api.openai.invalid/v1", "bearer", `{"b":1,"a":2}`)
	if err != nil {
		t.Fatalf("ComputeProviderMetadataDigest: %v", err)
	}
	d2, err := ComputeProviderMetadataDigest("OpenAI", "openai", "https://api.openai.invalid/v1", "bearer", `{"a":2,"b":1}`)
	if err != nil {
		t.Fatalf("ComputeProviderMetadataDigest reordered: %v", err)
	}
	if d1 != d2 || len(d1) != 64 || !isLowerHex64(d1) {
		t.Fatalf("digest = %q / %q, want equal lowercase 64-hex", d1, d2)
	}
	// Independent expected digest over the canonical fixed-field struct.
	type canon struct {
		AdapterID    string `json:"adapter_id"`
		AuthScheme   string `json:"auth_scheme"`
		BaseURL      string `json:"base_url"`
		MetadataJSON string `json:"metadata_json"`
		ProviderName string `json:"provider_name"`
	}
	enc, err := json.Marshal(canon{
		AdapterID:    "openai",
		AuthScheme:   "bearer",
		BaseURL:      "https://api.openai.invalid/v1",
		MetadataJSON: `{"a":2,"b":1}`,
		ProviderName: "OpenAI",
	})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(enc)
	if want := hex.EncodeToString(sum[:]); d1 != want {
		t.Fatalf("digest = %q, want %q", d1, want)
	}
	d3, err := ComputeProviderMetadataDigest("OpenAI", "openai", "https://changed.invalid/v1", "bearer", `{"a":2,"b":1}`)
	if err != nil {
		t.Fatalf("ComputeProviderMetadataDigest changed base_url: %v", err)
	}
	if d3 == d1 {
		t.Fatal("digest did not change when base_url changed")
	}
	for _, raw := range []string{
		`{"a":1,"a":2}`, `{"a":1} trailing`, `{"a":1}{"b":2}`, `{bad}`, ``,
		"\xff\xfe", strings.Repeat("a", maxProviderMetadataJSONBytes+1),
	} {
		if _, err := CanonicalProviderMetadataJSON(raw); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("CanonicalProviderMetadataJSON(%q) = %v, want ErrInvalidInput", raw, err)
		}
	}
}
