// Transitive dependency-rule scanner helpers.
//
// Uses `go list -deps -test` across every MVP GOOS/GOARCH build context so
// forbidden vault/store packages are detected even when reached only through
// intermediate packages or platform-specific build-tagged files.
package archtest

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
)

// transitiveViolation records one forbidden package reachable through the
// dependency closure of a restricted target pattern.
type transitiveViolation struct {
	Root       string // restricted go list pattern that reaches the package
	ImportPath string // forbidden package in the transitive closure
	Rule       string
}

// mvpPlatforms are the owner-decided MVP build contexts: darwin/amd64 is not in the MVP. The transitive rule is evaluated
// in each of these contexts, not only the host's.
var mvpPlatforms = []struct {
	GOOS   string
	GOARCH string
}{
	{GOOS: "windows", GOARCH: "amd64"},
	{GOOS: "linux", GOARCH: "amd64"},
	{GOOS: "linux", GOARCH: "arm64"},
	{GOOS: "darwin", GOARCH: "arm64"},
}

// goListEnv returns the environment for running go list offline, without cgo,
// without workspaces and with GOTOOLCHAIN=local, overriding any inherited
// values for the variables we care about.
func goListEnv() []string {
	return goListEnvFor("", "")
}

// goListEnvFor is goListEnv with an optional GOOS/GOARCH build context.
func goListEnvFor(goos, goarch string) []string {
	overrides := map[string]string{
		"CGO_ENABLED": "0",
		"GOTOOLCHAIN": "local",
		"GOPROXY":     "off",
		"GOFLAGS":     "",
		"GOWORK":      "off",
	}
	if goos != "" {
		overrides["GOOS"] = goos
	}
	if goarch != "" {
		overrides["GOARCH"] = goarch
	}
	env := make([]string, 0, len(os.Environ())+len(overrides))
	for _, entry := range os.Environ() {
		key := entry
		if idx := strings.IndexByte(entry, '='); idx >= 0 {
			key = entry[:idx]
		}
		upperKey := strings.ToUpper(key)
		if upperKey == "GOOS" || upperKey == "GOARCH" {
			continue
		}
		if _, replaced := overrides[upperKey]; replaced {
			continue
		}
		env = append(env, entry)
	}
	for key, value := range overrides {
		env = append(env, key+"="+value)
	}
	return env
}

// listDependencyClosure returns the sorted, de-duplicated import paths in the
// `go list -deps -test` closure of pattern for the given GOOS/GOARCH context,
// resolved from root.
func listDependencyClosure(root, pattern, goos, goarch string) ([]string, error) {
	cmd := exec.Command("go", "list", "-deps", "-test", "-f", "{{.ImportPath}}", pattern)
	cmd.Dir = root
	cmd.Env = goListEnvFor(goos, goarch)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("go list -deps -test %q (%s/%s) in %s: %w: %s", pattern, goos, goarch, root, err, strings.TrimSpace(stderr.String()))
	}

	seen := make(map[string]struct{})
	for _, line := range strings.Split(stdout.String(), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			seen[line] = struct{}{}
		}
	}
	deps := make([]string, 0, len(seen))
	for dep := range seen {
		deps = append(deps, dep)
	}
	sort.Strings(deps)
	return deps, nil
}

// findTransitiveViolations checks every target pattern's full dependency
// closure (including test dependencies) in each MVP GOOS/GOARCH build context
// for forbidden vault/store packages. Violations are de-duplicated across
// platforms; counts is the number of dependency paths inspected per target so
// callers can reject vacuous passes.
func findTransitiveViolations(root string, targets []string, prefixes []string) ([]transitiveViolation, map[string]int, error) {
	violationSet := make(map[string]transitiveViolation)
	counts := make(map[string]int, len(targets))
	for _, target := range targets {
		for _, platform := range mvpPlatforms {
			deps, err := listDependencyClosure(root, target, platform.GOOS, platform.GOARCH)
			if err != nil {
				return nil, counts, err
			}
			counts[target] += len(deps)
			for _, dep := range deps {
				if isForbiddenImport(dep, prefixes) {
					key := target + "\x00" + dep
					violationSet[key] = transitiveViolation{
						Root:       target,
						ImportPath: dep,
						Rule:       "ADR002-E1/INV-12",
					}
				}
			}
		}
	}
	violations := make([]transitiveViolation, 0, len(violationSet))
	for _, v := range violationSet {
		violations = append(violations, v)
	}
	sort.Slice(violations, func(i, j int) bool {
		if violations[i].Root != violations[j].Root {
			return violations[i].Root < violations[j].Root
		}
		return violations[i].ImportPath < violations[j].ImportPath
	})
	return violations, counts, nil
}
