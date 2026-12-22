package keyprovider

import (
	"errors"
	"strings"
	"testing"
)

func TestProviderOptionsValidation(t *testing.T) {
	t.Run("os-store valid", func(t *testing.T) {
		opts := ProviderOptions{Kind: KindOSStore, Target: "1api.vault/kek-v1"}
		if err := ValidateProviderOptions(opts); err != nil {
			t.Fatalf("ValidateProviderOptions(os-store) = %v, want nil", err)
		}
	})
	t.Run("os-store rejects unlock material", func(t *testing.T) {
		opts := ProviderOptions{Kind: KindOSStore, Target: "1api.vault/kek-v1", UnlockMaterial: []byte("passphrase")}
		if err := ValidateProviderOptions(opts); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("ValidateProviderOptions(os-store with material) = %v, want ErrInvalidInput", err)
		}
	})
	t.Run("passphrase valid", func(t *testing.T) {
		opts := ProviderOptions{Kind: KindPassphrase, DataDir: "data/keys", UnlockMaterial: []byte("correct horse battery staple")}
		if err := ValidateProviderOptions(opts); err != nil {
			t.Fatalf("ValidateProviderOptions(passphrase) = %v, want nil", err)
		}
	})
	t.Run("passphrase requires data dir", func(t *testing.T) {
		for _, dir := range []string{"", "   ", "bad\x00dir"} {
			opts := ProviderOptions{Kind: KindPassphrase, DataDir: dir}
			if err := ValidateProviderOptions(opts); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("ValidateProviderOptions(passphrase DataDir=%q) = %v, want ErrInvalidInput", dir, err)
			}
		}
	})
	t.Run("passphrase rejects target", func(t *testing.T) {
		opts := ProviderOptions{Kind: KindPassphrase, DataDir: "data", Target: "1api.vault/kek-v1", UnlockMaterial: []byte("p")}
		if err := ValidateProviderOptions(opts); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("ValidateProviderOptions(passphrase with target) = %v, want ErrInvalidInput", err)
		}
	})
	t.Run("passphrase requires non-empty unlock material", func(t *testing.T) {
		for _, material := range [][]byte{nil, []byte{}} {
			opts := ProviderOptions{Kind: KindPassphrase, DataDir: "data/keys", UnlockMaterial: material}
			if err := ValidateProviderOptions(opts); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("ValidateProviderOptions(passphrase empty material) = %v, want ErrInvalidInput", err)
			}
		}
	})
	t.Run("explicit kind required", func(t *testing.T) {
		for _, kind := range []ProviderKind{"", "kms", "OS-STORE", "passphrase "} {
			opts := ProviderOptions{Kind: kind, DataDir: "data", Target: "1api.vault/kek-v1"}
			if err := ValidateProviderOptions(opts); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("ValidateProviderOptions(kind=%q) = %v, want ErrInvalidInput", kind, err)
			}
		}
	})
	t.Run("oversize passphrase material rejected", func(t *testing.T) {
		opts := ProviderOptions{Kind: KindPassphrase, DataDir: "data", UnlockMaterial: make([]byte, maxPassphraseMaterialBytes+1)}
		if err := ValidateProviderOptions(opts); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("ValidateProviderOptions(oversize material) = %v, want ErrInvalidInput", err)
		}
	})
}

func TestValidateTarget(t *testing.T) {
	valid := []string{"1api.vault/kek-v1", "1api.vault/kek-v2", "svc_name-1/a.b_c-d", strings.Repeat("a", 128) + "/" + strings.Repeat("b", 128)}
	for _, target := range valid {
		if err := ValidateTarget(target); err != nil {
			t.Errorf("ValidateTarget(%q) = %v, want nil", target, err)
		}
	}
	invalid := []string{
		"", "noslash", "a/b/c", "/account", "service/", "1api.vault/kek v1",
		"1api.vault/kek\x00v1", "1api.vault/kek\nv1", "1api.vault/ké-v1", strings.Repeat("a", 129) + "/b",
	}
	for _, target := range invalid {
		if err := ValidateTarget(target); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("ValidateTarget(%q) = %v, want ErrInvalidInput", target, err)
		}
	}
}

func TestValidateProviderInfoHonestLabels(t *testing.T) {
	valid := []ProviderInfo{
		{Kind: KindOSStore, ProtectionLevel: ProtectionLevelOSStore, AlgorithmID: AlgorithmAES256GCM},
		{Kind: KindPassphrase, ProtectionLevel: ProtectionLevelPassphrase, AlgorithmID: AlgorithmAES256GCM},
	}
	for _, info := range valid {
		if err := ValidateProviderInfo(info); err != nil {
			t.Errorf("ValidateProviderInfo(%+v) = %v, want nil", info, err)
		}
	}
	invalid := []ProviderInfo{
		{Kind: KindOSStore, ProtectionLevel: "hardware-backed", AlgorithmID: AlgorithmAES256GCM},
		{Kind: KindOSStore, ProtectionLevel: "TPM", AlgorithmID: AlgorithmAES256GCM},
		{Kind: KindOSStore, ProtectionLevel: "Secure Enclave", AlgorithmID: AlgorithmAES256GCM},
		{Kind: KindPassphrase, ProtectionLevel: ProtectionLevelOSStore, AlgorithmID: AlgorithmAES256GCM},
		{Kind: KindOSStore, ProtectionLevel: ProtectionLevelOSStore, AlgorithmID: "AES-128-GCM"},
		{Kind: ProviderKind("hardware"), ProtectionLevel: ProtectionLevelOSStore, AlgorithmID: AlgorithmAES256GCM},
		{Kind: "", ProtectionLevel: ProtectionLevelOSStore, AlgorithmID: AlgorithmAES256GCM},
	}
	for _, info := range invalid {
		if err := ValidateProviderInfo(info); !errors.Is(err, ErrProviderLabelInvalid) {
			t.Errorf("ValidateProviderInfo(%+v) = %v, want ErrProviderLabelInvalid", info, err)
		}
	}
}

func TestValidateKEKInfo(t *testing.T) {
	valid := KEKInfo{Kind: KindPassphrase, ProtectionLevel: ProtectionLevelPassphrase, KekVersion: 1, AlgorithmID: AlgorithmAES256GCM}
	if err := ValidateKEKInfo(valid); err != nil {
		t.Fatalf("ValidateKEKInfo(valid) = %v, want nil", err)
	}
	cases := []struct {
		name string
		info KEKInfo
		want error
	}{
		{"zero version", KEKInfo{Kind: KindPassphrase, ProtectionLevel: ProtectionLevelPassphrase, KekVersion: 0, AlgorithmID: AlgorithmAES256GCM}, ErrInvalidInput},
		{"wrong label", KEKInfo{Kind: KindPassphrase, ProtectionLevel: "hardware-backed", KekVersion: 1, AlgorithmID: AlgorithmAES256GCM}, ErrProviderLabelInvalid},
		{"wrong algorithm", KEKInfo{Kind: KindPassphrase, ProtectionLevel: ProtectionLevelPassphrase, KekVersion: 1, AlgorithmID: "ChaCha20-Poly1305"}, ErrProviderLabelInvalid},
		{"unknown kind", KEKInfo{Kind: "tpm", ProtectionLevel: ProtectionLevelOSStore, KekVersion: 1, AlgorithmID: AlgorithmAES256GCM}, ErrProviderLabelInvalid},
	}
	for _, tc := range cases {
		if err := ValidateKEKInfo(tc.info); !errors.Is(err, tc.want) {
			t.Errorf("ValidateKEKInfo(%s) = %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestValidateWrappedKeyFormat(t *testing.T) {
	nonce := [NonceSize]byte{1, 2, 3, 4}
	valid := WrappedKey{AlgorithmID: AlgorithmAES256GCM, Nonce: nonce, Ciphertext: make([]byte, WrappedDEKSize)}
	if err := ValidateWrappedKey(valid); err != nil {
		t.Fatalf("ValidateWrappedKey(valid) = %v, want nil", err)
	}
	bad := []WrappedKey{
		{AlgorithmID: "AES-128-GCM", Nonce: nonce, Ciphertext: make([]byte, WrappedDEKSize)},
		{AlgorithmID: AlgorithmAES256GCM, Nonce: nonce, Ciphertext: make([]byte, WrappedDEKSize-1)},
		{AlgorithmID: AlgorithmAES256GCM, Nonce: nonce, Ciphertext: make([]byte, WrappedDEKSize+1)},
		{AlgorithmID: AlgorithmAES256GCM, Ciphertext: make([]byte, WrappedDEKSize)},
	}
	for i, w := range bad {
		if err := ValidateWrappedKey(w); !errors.Is(err, ErrProviderFailed) {
			t.Errorf("ValidateWrappedKey(bad[%d]) = %v, want ErrProviderFailed", i, err)
		}
	}
}
