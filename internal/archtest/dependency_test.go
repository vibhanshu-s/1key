// Package archtest holds static architecture-rule tests for the 1Key core module.
//
//   - INV-12: plugins/adapters run with least privilege and cannot read the
//     vault directly; they receive a scoped credential handle.
//   - GAP-19: no dedicated acceptance criterion for INV-12. Partial coverage is
//     recorded via AC-VLT-03 / PT-VLT-03 and AC-GW-07 / PT-GW-07.
//
// Status: scaffold rule test implemented in T010; it proves the scaffold has
// zero forbidden imports. It does not claim any Phase 1 feature works.
package archtest

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const expectedModulePath = "1api.local/core"

// forbiddenDependencyPrefixes lists internal package trees that data-plane
// packages (gateway, adapters) must never import, directly or as subpackages.
// Later tasks may add neutral contract packages for scoped handles; anything
// under internal/vault or internal/store stays forbidden here.
var forbiddenDependencyPrefixes = []string{
	expectedModulePath + "/internal/vault",
	expectedModulePath + "/internal/store",
}

// restrictedPackages are the data-plane package directories subject to the rule.
var restrictedPackages = []string{
	"internal/gateway",
}

// violation records one forbidden import found in a restricted package tree.
type violation struct {
	File       string // repo-relative path, slash-separated
	ImportPath string
	Rule       string
}

// isForbiddenImport reports whether importPath equals a forbidden prefix or is
// inside one of its subpackages. A sibling with a shared string prefix (for
// example "internal/vaultx") is not forbidden.
func isForbiddenImport(importPath string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if importPath == prefix || strings.HasPrefix(importPath, prefix+"/") {
			return true
		}
	}
	return false
}

// findViolations walks the given restricted package directories under root,
// parses imports of every Go file (including tests, excluding testdata/vendor)
// and returns any forbidden imports plus per-directory file counts.
func findViolations(root string, restricted []string, prefixes []string) ([]violation, map[string]int, error) {
	var violations []violation
	counts := make(map[string]int, len(restricted))
	fset := token.NewFileSet()

	for _, relDir := range restricted {
		slashDir := filepath.ToSlash(relDir)
		absDir := filepath.Join(root, filepath.FromSlash(slashDir))
		info, err := os.Stat(absDir)
		if err != nil {
			return nil, counts, err
		}
		if !info.IsDir() {
			return nil, counts, &os.PathError{Op: "stat", Path: absDir, Err: os.ErrInvalid}
		}

		err = filepath.WalkDir(absDir, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				name := d.Name()
				if path != absDir && (name == "testdata" || name == "vendor" || strings.HasPrefix(name, ".")) {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") {
				return nil
			}

			relPath, relErr := filepath.Rel(root, path)
			if relErr != nil {
				return relErr
			}
			relPath = filepath.ToSlash(relPath)

			file, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if parseErr != nil {
				return parseErr
			}
			counts[slashDir]++

			for _, spec := range file.Imports {
				importPath, unquoteErr := strconv.Unquote(spec.Path.Value)
				if unquoteErr != nil {
					return unquoteErr
				}
				if isForbiddenImport(importPath, prefixes) {
					violations = append(violations, violation{
						File:       relPath,
						ImportPath: importPath,
						Rule:       "ADR002-E1/INV-12",
					})
				}
			}
			return nil
		})
		if err != nil {
			return nil, counts, err
		}
	}

	sort.Slice(violations, func(i, j int) bool {
		if violations[i].File != violations[j].File {
			return violations[i].File < violations[j].File
		}
		return violations[i].ImportPath < violations[j].ImportPath
	})
	return violations, counts, nil
}

// moduleRoot returns the repository root (two levels above internal/archtest).
func moduleRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve module root: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("go.mod not found at module root %s: %v", root, err)
	}
	return root
}

// TestDependencyRule_ADR002_E1 is the live ADR002-E1 check: gateway and
// adapters must have zero imports of vault/store internals (direct or
// subpackages). Each restricted directory must contain at least one Go file so
// the check cannot pass vacuously.
func TestDependencyRule_ADR002_E1(t *testing.T) {
	root := moduleRoot(t)

	violations, counts, err := findViolations(root, restrictedPackages, forbiddenDependencyPrefixes)
	if err != nil {
		t.Fatalf("scan restricted packages: %v", err)
	}

	for _, relDir := range restrictedPackages {
		if counts[relDir] == 0 {
			t.Errorf("restricted package %q has no Go files scanned; rule would pass vacuously", relDir)
		}
	}

	if len(violations) > 0 {
		for _, v := range violations {
			t.Errorf("%s: forbidden import %q violates %s: gateway/adapters must use explicit interfaces and scoped credential handles (INV-12, ADR002-E1); references AC-VLT-03/PT-VLT-03 and AC-GW-07/PT-GW-07 partial",
				v.File, v.ImportPath, v.Rule)
		}
		t.Fatalf("ADR002-E1 FAILED: %d forbidden import(s) in data-plane packages", len(violations))
	}

	t.Logf("ADR002-E1 OK: scanned %d Go files in %s; zero imports of %s (INV-12)",
		counts["internal/gateway"],
		strings.Join(restrictedPackages, ", "),
		strings.Join(forbiddenDependencyPrefixes, ", "))
}

// TestForbiddenImportMatching is a self-check of the matcher logic, including
// direct, subpackage, and sibling-prefix edge cases.
func TestForbiddenImportMatching(t *testing.T) {
	cases := []struct {
		name       string
		importPath string
		want       bool
	}{
		{"direct vault", "1api.local/core/internal/vault", true},
		{"vault subpackage", "1api.local/core/internal/vault/keys", true},
		{"direct store", "1api.local/core/internal/store", true},
		{"store subpackage", "1api.local/core/internal/store/sqlite", true},
		{"sibling prefix not forbidden", "1api.local/core/internal/vaultx", false},
		{"policy package allowed", "1api.local/core/internal/policy", false},
		{"std library allowed", "net/http", false},
		{"empty path allowed", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isForbiddenImport(tc.importPath, forbiddenDependencyPrefixes); got != tc.want {
				t.Errorf("isForbiddenImport(%q) = %v, want %v", tc.importPath, got, tc.want)
			}
		})
	}
}

// TestDependencyRuleDetectsForbiddenImports_NegativeSelfCheck ensures the
// scanner genuinely fails when a forbidden import is present (direct import,
// nested subpackage, test file) and ignores allowed imports.
func TestDependencyRuleDetectsForbiddenImports_NegativeSelfCheck(t *testing.T) {
	root := t.TempDir()

	files := map[string]string{
		"internal/gateway/gateway.go":        "package gateway\n\nimport (\n\t\"1api.local/core/internal/vault\"\n\t\"net/http\"\n)\n\nvar _ = http.MethodGet\nvar _ = vault.PackageMarker\n",
		"internal/gateway/nested/sub.go":     "package nested\n\nimport _ \"1api.local/core/internal/vault/keys\"\n",
		"internal/gateway/gateway_test.go":   "package gateway\n\nimport _ \"1api.local/core/internal/store\"\n",
		"internal/adapters/openai/openai.go": "package openai\n\nimport (\n\t_ \"1api.local/core/internal/store/sqlite\"\n\t_ \"1api.local/core/internal/policy\"\n)\n",
		"internal/adapters/allowed.go":       "package adapters\n\nimport _ \"1api.local/core/internal/vaultx\"\n",
	}
	for rel, content := range files {
		abs := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", abs, err)
		}
		if err := os.WriteFile(abs, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", abs, err)
		}
	}

	violations, counts, err := findViolations(root, []string{"internal/gateway", "internal/adapters"}, forbiddenDependencyPrefixes)
	if err != nil {
		t.Fatalf("scan synthetic tree: %v", err)
	}

	want := []violation{
		{File: "internal/adapters/openai/openai.go", ImportPath: "1api.local/core/internal/store/sqlite", Rule: "ADR002-E1/INV-12"},
		{File: "internal/gateway/gateway.go", ImportPath: "1api.local/core/internal/vault", Rule: "ADR002-E1/INV-12"},
		{File: "internal/gateway/gateway_test.go", ImportPath: "1api.local/core/internal/store", Rule: "ADR002-E1/INV-12"},
		{File: "internal/gateway/nested/sub.go", ImportPath: "1api.local/core/internal/vault/keys", Rule: "ADR002-E1/INV-12"},
	}
	if len(violations) != len(want) {
		t.Fatalf("got %d violations (%+v), want %d (%+v)", len(violations), violations, len(want), want)
	}
	for i := range want {
		if violations[i] != want[i] {
			t.Errorf("violation[%d] = %+v, want %+v", i, violations[i], want[i])
		}
	}
	if counts["internal/gateway"] != 3 {
		t.Errorf("scanned %d gateway files, want 3", counts["internal/gateway"])
	}
	if counts["internal/adapters"] != 2 {
		t.Errorf("scanned %d adapters files, want 2", counts["internal/adapters"])
	}
}

// TestModuleLayoutScaffold verifies the ADR-002 component module layout exists
// with compiling package declarations and that go.mod uses the approved
// placeholder module path.
func TestModuleLayoutScaffold(t *testing.T) {
	root := moduleRoot(t)

	expectedPackages := map[string]string{
		"cmd/1key":             "main",
		"internal/onekey":      "onekey",
		"internal/browser":     "browser",
		"internal/frame":       "frame",
		"internal/procpeer":    "procpeer",
		"internal/logx":        "logx",
		"internal/gateway":     "gateway",
		"internal/vault":       "vault",
		"internal/keyprovider": "keyprovider",
		"internal/audit":       "audit",
		"internal/store":       "store",
		"internal/redaction":   "redaction",
		"internal/canary":      "canary",
	}

	fset := token.NewFileSet()
	for relDir, wantPkg := range expectedPackages {
		absDir := filepath.Join(root, filepath.FromSlash(relDir))
		entries, err := os.ReadDir(absDir)
		if err != nil {
			t.Errorf("expected scaffold directory %s: %v", relDir, err)
			continue
		}
		found := false
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
				continue
			}
			file, parseErr := parser.ParseFile(fset, filepath.Join(absDir, entry.Name()), nil, parser.PackageClauseOnly)
			if parseErr != nil {
				t.Errorf("parse %s/%s: %v", relDir, entry.Name(), parseErr)
				continue
			}
			if file.Name.Name != wantPkg {
				t.Errorf("%s/%s declares package %q, want %q", relDir, entry.Name(), file.Name.Name, wantPkg)
				continue
			}
			found = true
		}
		if !found {
			t.Errorf("scaffold directory %s has no non-test Go file declaring package %q", relDir, wantPkg)
		}
	}

	goMod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	var moduleLine string
	for _, line := range strings.Split(string(goMod), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "module ") {
			moduleLine = strings.TrimPrefix(line, "module ")
			break
		}
	}
	if moduleLine != expectedModulePath {
		t.Errorf("go.mod module path = %q, want %q", moduleLine, expectedModulePath)
	}
}
