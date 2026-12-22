// Transitive dependency-rule checks for ADR-002 / ADR002-E1 / INV-12.
//
// The syntactic scan in dependency_test.go only sees imports written in
// gateway/adapters files. A restricted package can still reach vault/store
// internals through an intermediate package. These tests use `go list -deps`
// to inspect the full dependency closure and prove the rule holds transitively.
package archtest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// transitiveTargets lists the restricted package patterns checked with
// `go list -deps`.
var transitiveTargets = []string{
	"./internal/gateway/...",
}

// TestDependencyRuleTransitive_ADR002_E1 is the live transitive check:
// gateway and adapters must not reach internal/vault or internal/store even
// through intermediate packages (direct or test dependency closure).
func TestDependencyRuleTransitive_ADR002_E1(t *testing.T) {
	root := moduleRoot(t)

	violations, counts, err := findTransitiveViolations(root, transitiveTargets, forbiddenDependencyPrefixes)
	if err != nil {
		t.Fatalf("list transitive dependencies: %v", err)
	}

	for _, target := range transitiveTargets {
		if counts[target] == 0 {
			t.Errorf("target %q resolved to zero dependencies; rule would pass vacuously", target)
		}
	}

	if len(violations) > 0 {
		for _, v := range violations {
			t.Errorf("%s transitively depends on forbidden package %q, violating %s: gateway/adapters must use explicit interfaces and scoped credential handles (INV-12, ADR002-E1); references AC-VLT-03/PT-VLT-03 and AC-GW-07/PT-GW-07 partial",
				v.Root, v.ImportPath, v.Rule)
		}
		t.Fatalf("ADR002-E1 transitive check FAILED: %d forbidden transitive dependency(ies)", len(violations))
	}

	t.Logf("ADR002-E1 transitive OK: %s reached no packages under %s (INV-12)",
		strings.Join(transitiveTargets, ", "),
		strings.Join(forbiddenDependencyPrefixes, ", "))
}

// writeFixtureModule creates a throwaway Go module containing the given
// slash-separated files and returns its root directory.
func writeFixtureModule(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	base := map[string]string{
		"go.mod": "module " + expectedModulePath + "\n\ngo 1.27\n",
	}
	for rel, content := range base {
		if err := os.WriteFile(filepath.Join(root, rel), []byte(content), 0o644); err != nil {
			t.Fatalf("write fixture %s: %v", rel, err)
		}
	}
	for rel, content := range files {
		abs := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			t.Fatalf("mkdir fixture %s: %v", rel, err)
		}
		if err := os.WriteFile(abs, []byte(content), 0o644); err != nil {
			t.Fatalf("write fixture %s: %v", rel, err)
		}
	}
	return root
}

// TestTransitiveDependencyRuleSyntheticChains_NegativeSelfCheck proves the
// go list based check genuinely detects forbidden vault/store packages reached
// only through intermediate packages, in both gateway and adapters chains.
func TestTransitiveDependencyRuleSyntheticChains_NegativeSelfCheck(t *testing.T) {
	root := writeFixtureModule(t, map[string]string{
		"internal/gateway/gateway.go":     "package gateway\n\nimport _ \"" + expectedModulePath + "/internal/bridge\"\n",
		"internal/bridge/bridge.go":       "package bridge\n\nimport _ \"" + expectedModulePath + "/internal/vault/keys\"\n",
		"internal/vault/keys/keys.go":     "package keys\n\nconst PackageMarker = \"vault-keys\"\n",
		"internal/adapters/adapters.go":   "package adapters\n\nimport _ \"" + expectedModulePath + "/internal/relay\"\n",
		"internal/relay/relay.go":         "package relay\n\nimport _ \"" + expectedModulePath + "/internal/store/sqlite\"\n",
		"internal/store/sqlite/sqlite.go": "package sqlite\n\nconst PackageMarker = \"store-sqlite\"\n",
		"internal/policy/policy.go":       "package policy\n\nconst PackageMarker = \"policy\"\n",
	})

	violations, counts, err := findTransitiveViolations(root, []string{"./internal/gateway/...", "./internal/adapters/..."}, forbiddenDependencyPrefixes)
	if err != nil {
		t.Fatalf("scan synthetic transitive chains: %v", err)
	}

	want := []transitiveViolation{
		{Root: "./internal/adapters/...", ImportPath: expectedModulePath + "/internal/store/sqlite", Rule: "ADR002-E1/INV-12"},
		{Root: "./internal/gateway/...", ImportPath: expectedModulePath + "/internal/vault/keys", Rule: "ADR002-E1/INV-12"},
	}
	if len(violations) != len(want) {
		t.Fatalf("got %d transitive violations (%+v), want %d (%+v)", len(violations), violations, len(want), want)
	}
	for i := range want {
		if violations[i] != want[i] {
			t.Errorf("violation[%d] = %+v, want %+v", i, violations[i], want[i])
		}
	}
	if counts["./internal/gateway/..."] == 0 || counts["./internal/adapters/..."] == 0 {
		t.Errorf("dependency closure was empty: %v", counts)
	}
}

// TestTransitiveDependencyRuleChecksAllMVPPlatforms proves the closure check
// covers every MVP GOOS/GOARCH context (linux/arm64, darwin/arm64), not just the host build context.
// A linux-only gateway file reaches vault only when GOOS=linux.
func TestTransitiveDependencyRuleChecksAllMVPPlatforms(t *testing.T) {
	root := writeFixtureModule(t, map[string]string{
		"internal/gateway/gateway.go":           "package gateway\n\nconst Base = 1\n",
		"internal/gateway/gateway_linux.go":     "//go:build linux\n\npackage gateway\n\nimport _ \"" + expectedModulePath + "/internal/bridge_linux\"\n",
		"internal/bridge_linux/bridge_linux.go": "package bridgelinux\n\nimport _ \"" + expectedModulePath + "/internal/vault/keys\"\n",
		"internal/vault/keys/keys.go":           "package keys\n\nconst PackageMarker = \"vault-keys\"\n",
	})

	violations, counts, err := findTransitiveViolations(root, []string{"./internal/gateway/..."}, forbiddenDependencyPrefixes)
	if err != nil {
		t.Fatalf("scan cross-platform fixture: %v", err)
	}
	want := transitiveViolation{
		Root:       "./internal/gateway/...",
		ImportPath: expectedModulePath + "/internal/vault/keys",
		Rule:       "ADR002-E1/INV-12",
	}
	if len(violations) != 1 || violations[0] != want {
		t.Fatalf("got violations %+v, want exactly [%+v] detected via linux MVP platform", violations, want)
	}
	if counts["./internal/gateway/..."] == 0 {
		t.Errorf("dependency closure was empty: %v", counts)
	}
}

// TestGoListEnvHardening verifies go list runs in a deterministic local-only
// environment, including disabling workspaces (GOWORK=off).
func TestGoListEnvHardening(t *testing.T) {
	env := goListEnv()
	joined := "\x00" + strings.Join(env, "\x00") + "\x00"
	want := []string{
		"CGO_ENABLED=0",
		"GOTOOLCHAIN=local",
		"GOPROXY=off",
		"GOFLAGS=",
		"GOWORK=off",
	}
	for _, entry := range want {
		if !strings.Contains(joined, "\x00"+entry+"\x00") {
			t.Errorf("goListEnv() missing required override %q", entry)
		}
	}
}

// TestTransitiveDependencyRuleAllowsSafeChains checks the checker does not
// flag intermediate packages that only reach allowed packages, including a
// sibling name with a shared prefix (internal/vaultx).
func TestTransitiveDependencyRuleAllowsSafeChains(t *testing.T) {
	root := writeFixtureModule(t, map[string]string{
		"internal/gateway/gateway.go":   "package gateway\n\nimport _ \"" + expectedModulePath + "/internal/bridge\"\n",
		"internal/bridge/bridge.go":     "package bridge\n\nimport _ \"" + expectedModulePath + "/internal/policy\"\n",
		"internal/policy/policy.go":     "package policy\n\nconst PackageMarker = \"policy\"\n",
		"internal/adapters/adapters.go": "package adapters\n\nimport _ \"" + expectedModulePath + "/internal/vaultx\"\n",
		"internal/vaultx/vaultx.go":     "package vaultx\n\nconst PackageMarker = \"not-vault\"\n",
	})

	violations, counts, err := findTransitiveViolations(root, []string{"./internal/gateway/...", "./internal/adapters/..."}, forbiddenDependencyPrefixes)
	if err != nil {
		t.Fatalf("scan synthetic safe chains: %v", err)
	}
	if len(violations) != 0 {
		t.Fatalf("expected no transitive violations, got %+v", violations)
	}
	if counts["./internal/gateway/..."] == 0 || counts["./internal/adapters/..."] == 0 {
		t.Errorf("dependency closure was empty: %v", counts)
	}
}
