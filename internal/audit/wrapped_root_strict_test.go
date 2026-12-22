package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

func t041Replace(t *testing.T, s, old, next string) string {
	t.Helper()
	if !strings.Contains(s, old) {
		t.Fatalf("test setup missing %q in %s", old, s)
	}
	return strings.Replace(s, old, next, 1)
}

func TestT043WrappedRootStrictRejections(t *testing.T) {
	dir := t.TempDir()
	pass := []byte("CANARY-PASSPHRASE-t043-tamper")
	p, err := newPassphraseRootProviderWithKDF(dir, pass, t018TestKDF{})
	if err != nil {
		t.Fatalf("newPassphraseRootProviderWithKDF: %v", err)
	}
	ctx := context.Background()
	if err := p.CreateRoot(ctx, RootRecord{RootLineage: "lineage-t043", Root: bytes.Repeat([]byte{0x6d}, RootKeySize)}); err != nil {
		t.Fatalf("CreateRoot: %v", err)
	}
	path, _ := PassphraseRootItemPath(dir)
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read original item: %v", err)
	}
	base := string(original)
	cases := map[string]string{
		"malformed": "{",
		"literal duplicate format_version last canonical": t041Replace(t, base,
			`"format_version":1`, `"format_version":2,"format_version":1`),
		"escaped duplicate format_version": t041Replace(t, base,
			`"format_version":1`, `"format_version":1,"\u0066ormat_version":1`),
		"case variant duplicate format_version last canonical": t041Replace(t, base,
			`"format_version":1`, `"format_version":2,"Format_Version":1`),
		"case variant format_version only": t041Replace(t, base,
			`"format_version":1`, `"Format_Version":1`),
		"literal duplicate root_lineage last canonical": t041Replace(t, base,
			`"root_lineage":"lineage-t043"`, `"root_lineage":"decoy","root_lineage":"lineage-t043"`),
		"escaped duplicate kdf id": t041Replace(t, base,
			`"kdf":{"id":`, `"kdf":{"id":"decoy","\u0069d":`),
		"literal duplicate kdf id last canonical": t041Replace(t, base,
			`"kdf":{"id":`, `"kdf":{"id":"decoy","id":`),
		"case variant duplicate kdf id last canonical": t041Replace(t, base,
			`"kdf":{"id":`, `"kdf":{"id":"decoy","Id":`),
		"case variant kdf id only": t041Replace(t, base,
			`"kdf":{"id":`, `"kdf":{"Id":`),
		"nested escaped duplicate kdf version": t041Replace(t, base,
			`"kdf":{"id":"Argon2id","version":19`, `"kdf":{"id":"Argon2id","version":16,"\u0076ersion":19`),
		"nested case variant kdf parallelism only": t041Replace(t, base,
			`"parallelism":`, `"Parallelism":`),
		"unknown field": t041Replace(t, base, `{`, `{"extra":true,`),
		"trailing data": base + `{}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
				t.Fatalf("write tampered item: %v", err)
			}
			if _, err := p.LoadRoot(ctx); !errors.Is(err, ErrWrappedRootInvalid) {
				t.Fatalf("LoadRoot error = %v, want ErrWrappedRootInvalid", err)
			}
		})
	}
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatalf("restore item: %v", err)
	}
	if _, err := p.LoadRoot(ctx); err != nil {
		t.Fatalf("restored canonical item rejected: %v", err)
	}

	// Negative controls: encoding/json accepted duplicate/case-variant keys.
	var generic map[string]any
	if err := json.Unmarshal([]byte(cases["literal duplicate format_version last canonical"]), &generic); err != nil {
		t.Fatalf("encoding/json negative control rejected duplicate: %v", err)
	}
	if generic["format_version"] != float64(1) {
		t.Fatalf("encoding/json last-wins format_version = %v", generic["format_version"])
	}
	var caseItem wrappedRootItem
	if err := json.Unmarshal([]byte(cases["case variant format_version only"]), &caseItem); err != nil {
		t.Fatalf("encoding/json negative control rejected case variant struct: %v", err)
	}
	if caseItem.FormatVersion != 1 {
		t.Fatalf("encoding/json case-insensitive struct format_version = %d", caseItem.FormatVersion)
	}
}
