// Cross-platform compile check contract tests.
//
// scripts/check.sh and scripts/check.ps1 must cross-build all packages and
// compile test binaries (go test -c) for every required GOOS/GOARCH target,
// run go vet per target, bound command time, place artifacts in a temporary
// directory and remove that directory on success and failure. These are
// compile-only checks: runtime tests on Linux/macOS, Linux OFD locking and
// Unix permission semantics are NOT RUN by them on a Windows host.
package archtest

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

var requiredCrossTargets = []string{
	"windows/amd64",
	"linux/amd64",
	"linux/arm64",
	"darwin/amd64",
	"darwin/arm64",
}

var fakeTestPackages = []string{
	"1api.local/core/internal/example",
	"1api.local/core/internal/store",
}

// TestCrossPlatformScriptsDeclareRequiredTargetMatrix statically parses the
// target declarations from both check scripts and requires the exact required
// target set. This is a contract check on the declarations only; the live
// execution contract is verified by the tests below.
func TestCrossPlatformScriptsDeclareRequiredTargetMatrix(t *testing.T) {
	root := moduleRoot(t)

	shBytes, err := os.ReadFile(filepath.Join(root, "scripts", "check.sh"))
	if err != nil {
		t.Fatalf("read scripts/check.sh: %v", err)
	}
	shTargets := parseShCrossTargets(t, string(shBytes))

	psBytes, err := os.ReadFile(filepath.Join(root, "scripts", "check.ps1"))
	if err != nil {
		t.Fatalf("read scripts/check.ps1: %v", err)
	}
	psTargets := parsePsCrossTargets(t, string(psBytes))

	want := append([]string(nil), requiredCrossTargets...)
	sort.Strings(want)
	for name, got := range map[string][]string{"scripts/check.sh": shTargets, "scripts/check.ps1": psTargets} {
		sorted := append([]string(nil), got...)
		sort.Strings(sorted)
		if strings.Join(sorted, ",") != strings.Join(want, ",") {
			t.Errorf("%s cross targets = %v, want %v", name, got, requiredCrossTargets)
		}
		if len(got) != len(requiredCrossTargets) {
			t.Errorf("%s declares %d target(s), want exactly %d (%v)", name, len(got), len(requiredCrossTargets), requiredCrossTargets)
		}
	}
}

func parseShCrossTargets(t *testing.T, script string) []string {
	t.Helper()
	re := regexp.MustCompile(`(?m)^CROSS_TARGETS="([^"]+)"\s*$`)
	m := re.FindStringSubmatch(script)
	if m == nil {
		t.Fatalf("scripts/check.sh does not declare a CROSS_TARGETS=\"...\" target list")
	}
	return strings.Fields(m[1])
}

// TestCrossPlatformDocsStateRuntimeLimits verifies the documentation added by
// honestly states that cross-compilation is compile-only and that
// runtime tests on Linux/macOS, Linux OFD locking and Unix permission tests
// are NOT RUN on this Windows host.
func TestCrossPlatformDocsStateRuntimeLimits(t *testing.T) {
	root := moduleRoot(t)
	docBytes, err := os.ReadFile(filepath.Join(root, "docs", "CROSS_PLATFORM_CHECKS.md"))
	if err != nil {
		t.Fatalf("read docs/CROSS_PLATFORM_CHECKS.md: %v", err)
	}
	doc := string(docBytes)
	for _, want := range []string{
		"NOT RUN",
		"Linux OFD locking",
		"Unix file permission",
		"NOT executed",
		"compile-only",
		"go test -c",
		"CROSS_CHECK_TIMEOUT_SECONDS",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("docs/CROSS_PLATFORM_CHECKS.md missing required honest-limit text %q", want)
		}
	}
	for _, target := range requiredCrossTargets {
		if !strings.Contains(doc, target) {
			t.Errorf("docs/CROSS_PLATFORM_CHECKS.md does not list target %s", target)
		}
	}
	for _, rel := range []string{"README.md", filepath.Join("docs", "STORE.md")} {
		data, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		text := string(data)
		for _, want := range []string{"NOT RUN", "Linux OFD", "Unix permission"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s missing required honest-limit text %q", rel, want)
			}
		}
	}
}

func parsePsCrossTargets(t *testing.T, script string) []string {
	t.Helper()
	re := regexp.MustCompile(`(?m)^\$crossTargets\s*=\s*@\(([^)]*)\)\s*$`)
	m := re.FindStringSubmatch(script)
	if m == nil {
		t.Fatalf("scripts/check.ps1 does not declare a $crossTargets = @(...) target list")
	}
	var targets []string
	for _, q := range regexp.MustCompile(`'([^']+)'`).FindAllStringSubmatch(m[1], -1) {
		targets = append(targets, q[1])
	}
	if len(targets) == 0 {
		t.Fatalf("scripts/check.ps1 $crossTargets is empty")
	}
	for _, raw := range strings.Split(m[1], ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if !strings.HasPrefix(raw, "'") || !strings.HasSuffix(raw, "'") {
			t.Fatalf("scripts/check.ps1 $crossTargets contains non-literal element %q", raw)
		}
	}
	return targets
}

// fakeGoShimSh is a POSIX sh fake "go" used to verify scripts/check.sh
// invokes the full cross matrix with the right environment and arguments
// without performing real compilations. It records every invocation to
// FAKE_GO_LOG as tab-separated fields:
//
//	GOOS GOARCH CGO_ENABLED GOTOOLCHAIN GOPROXY arg1 arg2 ...
//
// It simulates version, list, build -o and test -c behavior. Failure and
// vacuity cases are injected via environment variables.
const fakeGoShimSh = `#!/bin/sh
log="${FAKE_GO_LOG:-}"
if [ -n "$log" ]; then
    {
        printf '%s\t%s\t%s\t%s\t%s' "${GOOS-}" "${GOARCH-}" "${CGO_ENABLED-}" "${GOTOOLCHAIN-}" "${GOPROXY-}"
        for arg in "$@"; do
            printf '\t%s' "$arg"
        done
        printf '\n'
    } >> "$log"
fi
kind="${1-}"
if [ "$kind" = "version" ]; then
    printf 'go version go1.27.5 windows/amd64\n'
    exit 0
fi
target="${GOOS-}/${GOARCH-}"
fail_target="${FAKE_GO_FAIL_TARGET:-}"
fail_kind="${FAKE_GO_FAIL_KIND:-}"
if [ -n "$fail_target" ] && [ "$target" = "$fail_target" ] && { [ -z "$fail_kind" ] || [ "$kind" = "$fail_kind" ]; }; then
    printf 'fake go: forced failure kind=%s target=%s\n' "$kind" "$target" >&2
    exit 1
fi
if [ -n "${FAKE_GO_SLEEP_TARGET:-}" ] && [ "$target" = "$FAKE_GO_SLEEP_TARGET" ] && [ "$kind" = "${FAKE_GO_SLEEP_KIND:-build}" ]; then
    sleep "${FAKE_GO_SLEEP_SECONDS:-30}"
    exit 0
fi
if [ "$kind" = "list" ]; then
    if [ "${FAKE_GO_EMPTY_LIST:-}" = "1" ]; then
        exit 0
    fi
    printf '%s\n' '1api.local/core/internal/example' '1api.local/core/internal/store'
    exit 0
fi
write_artifact() {
    out="$1"
    mkdir -p "$(dirname "$out")" || exit 1
    mode="${FAKE_GO_ARTIFACT_MODE:-ok}"
    fail_kind="${FAKE_GO_ARTIFACT_FAIL_KIND:-}"
    if [ -n "$fail_kind" ] && [ "$fail_kind" != "$kind" ]; then
        mode="ok"
    fi
    case "$mode" in
        missing) ;;
        empty) : > "$out" ;;
        *) printf 'fake-artifact' > "$out" ;;
    esac
}
if [ "$kind" = "build" ]; then
    prev=""
    for arg in "$@"; do
        if [ "$prev" = "-o" ]; then
            write_artifact "$arg"
            exit $?
        fi
        prev="$arg"
    done
    exit 0
fi
if [ "$kind" = "test" ] && [ "${2-}" = "-c" ] && [ "${3-}" = "-o" ]; then
    write_artifact "${4-}"
    exit $?
fi
exit 0
`

// writeFakeGoShimSh writes the POSIX fake go shim into dir and returns its path.
func writeFakeGoShimSh(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "go")
	if err := os.WriteFile(path, []byte(fakeGoShimSh), 0o755); err != nil {
		t.Fatalf("write fake go shim: %v", err)
	}
	return path
}

// fakeGoShimSource is a small Go program used as a fake "go.exe"/"go" for the
// PowerShell script contract test. It has the same behavior and log format as
// fakeGoShimSh.
const fakeGoShimSource = `package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func main() {
	args := os.Args[1:]
	if logPath := os.Getenv("FAKE_GO_LOG"); logPath != "" {
		fields := []string{os.Getenv("GOOS"), os.Getenv("GOARCH"), os.Getenv("CGO_ENABLED"), os.Getenv("GOTOOLCHAIN"), os.Getenv("GOPROXY")}
		fields = append(fields, args...)
		if f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
			_, _ = f.WriteString(strings.Join(fields, "\t") + "\n")
			_ = f.Close()
		}
	}
	kind := ""
	if len(args) > 0 {
		kind = args[0]
	}
	if kind == "version" {
		fmt.Println("go version go1.27.5 windows/amd64")
		return
	}
	target := os.Getenv("GOOS") + "/" + os.Getenv("GOARCH")
	failTarget := os.Getenv("FAKE_GO_FAIL_TARGET")
	failKind := os.Getenv("FAKE_GO_FAIL_KIND")
	if failTarget != "" && target == failTarget && (failKind == "" || failKind == kind) {
		fmt.Fprintf(os.Stderr, "fake go: forced failure kind=%s target=%s\n", kind, target)
		os.Exit(1)
	}
	if sleepTarget := os.Getenv("FAKE_GO_SLEEP_TARGET"); sleepTarget != "" && target == sleepTarget &&
		kind == func() string {
			if k := os.Getenv("FAKE_GO_SLEEP_KIND"); k != "" {
				return k
			}
			return "build"
		}() {
		seconds, _ := strconv.Atoi(os.Getenv("FAKE_GO_SLEEP_SECONDS"))
		if seconds <= 0 {
			seconds = 30
		}
		time.Sleep(time.Duration(seconds) * time.Second)
		return
	}
	if kind == "list" {
		if os.Getenv("FAKE_GO_EMPTY_LIST") == "1" {
			return
		}
		fmt.Println("1api.local/core/internal/example")
		fmt.Println("1api.local/core/internal/store")
		return
	}
	writeArtifact := func(out string) {
		if out == "" {
			return
		}
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
			os.Exit(1)
		}
		mode := os.Getenv("FAKE_GO_ARTIFACT_MODE")
		if failKind := os.Getenv("FAKE_GO_ARTIFACT_FAIL_KIND"); failKind != "" && failKind != kind {
			mode = "ok"
		}
		data := []byte("fake-artifact")
		switch mode {
		case "missing":
			return
		case "empty":
			data = nil
		}
		if err := os.WriteFile(out, data, 0o600); err != nil {
			os.Exit(1)
		}
	}
	if kind == "build" {
		for i, arg := range args {
			if arg == "-o" && i+1 < len(args) {
				writeArtifact(args[i+1])
				return
			}
		}
		return
	}
	if kind == "test" && len(args) >= 5 && args[1] == "-c" && args[2] == "-o" {
		writeArtifact(args[3])
	}
}
`

type fakeGoInvocation struct {
	GOOS      string
	GOARCH    string
	CGO       string
	Toolchain string
	Proxy     string
	Args      []string
}

func parseFakeGoLog(t *testing.T, path string) []fakeGoInvocation {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fake go log %s: %v", path, err)
	}
	var invocations []fakeGoInvocation
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		if line == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 6 {
			t.Fatalf("malformed fake go log line (%d fields): %q", len(fields), line)
		}
		invocations = append(invocations, fakeGoInvocation{
			GOOS:      fields[0],
			GOARCH:    fields[1],
			CGO:       fields[2],
			Toolchain: fields[3],
			Proxy:     fields[4],
			Args:      fields[5:],
		})
	}
	return invocations
}

func envWithout(env []string, keys ...string) []string {
	drop := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		drop[strings.ToUpper(key)] = struct{}{}
	}
	filtered := make([]string, 0, len(env))
	for _, entry := range env {
		key := entry
		if idx := strings.IndexByte(entry, '='); idx >= 0 {
			key = entry[:idx]
		}
		if _, ok := drop[strings.ToUpper(key)]; ok {
			continue
		}
		filtered = append(filtered, entry)
	}
	return filtered
}

func appendEnv(env []string, overrides map[string]string) []string {
	out := append([]string(nil), env...)
	for key, value := range overrides {
		out = append(out, key+"="+value)
	}
	return out
}

// assertCrossMatrix verifies that log contains the complete expected contract:
// for each target, go build -trimpath ./..., go build -o <tmp> ./cmd/1key,
// go vet ./..., go list -f ..., and go test -c -o <tmp> <pkg> for every test
// package, all with target GOOS/GOARCH and offline/CGO-off/toolchain-local
// environment, with unique artifact paths outside the repository that no
// longer exist after the script returned (temp cleanup).
func assertCrossMatrix(t *testing.T, root string, invocations []fakeGoInvocation, scriptOutput string) {
	t.Helper()
	type targetCalls struct {
		buildAll    int
		buildMain   int
		vet         int
		list        int
		testCompile map[string]int
	}
	perTarget := make(map[string]*targetCalls, len(requiredCrossTargets))
	for _, target := range requiredCrossTargets {
		perTarget[target] = &targetCalls{testCompile: make(map[string]int)}
	}
	seenTestArtifacts := make(map[string]string)
	for _, inv := range invocations {
		if len(inv.Args) == 0 {
			continue
		}
		kind := inv.Args[0]
		if kind == "version" {
			continue
		}
		target := inv.GOOS + "/" + inv.GOARCH
		calls, ok := perTarget[target]
		if !ok {
			continue // host build/vet/test runs under the host environment.
		}
		if inv.CGO != "0" || inv.Toolchain != "local" || inv.Proxy != "off" {
			t.Errorf("%s %v: cross target env CGO_ENABLED=%q GOTOOLCHAIN=%q GOPROXY=%q, want 0/local/off",
				target, inv.Args, inv.CGO, inv.Toolchain, inv.Proxy)
		}
		switch kind {
		case "build":
			if len(inv.Args) == 5 && inv.Args[1] == "-trimpath" && inv.Args[2] == "-o" && inv.Args[3] != "" && inv.Args[4] == "./cmd/1key" {
				if !strings.EqualFold(filepath.Base(inv.Args[3]), "1key") && !strings.EqualFold(filepath.Base(inv.Args[3]), "1key.exe") {
					t.Errorf("%s: unexpected cross binary artifact path %q", target, inv.Args[3])
				}
				calls.buildMain++
				assertTempArtifactCleaned(t, root, inv.Args[3])
				continue
			}
			if len(inv.Args) == 3 && inv.Args[1] == "-trimpath" && inv.Args[2] == "./..." {
				calls.buildAll++
				continue
			}
			t.Errorf("%s: unexpected go build invocation %v", target, inv.Args)
		case "vet":
			if len(inv.Args) == 2 && inv.Args[1] == "./..." {
				calls.vet++
				continue
			}
			t.Errorf("%s: unexpected go vet invocation %v", target, inv.Args)
		case "list":
			if len(inv.Args) == 4 && inv.Args[1] == "-f" && inv.Args[3] == "./..." {
				calls.list++
				continue
			}
			t.Errorf("%s: unexpected go list invocation %v", target, inv.Args)
		case "test":
			if len(inv.Args) != 5 || inv.Args[1] != "-c" || inv.Args[2] != "-o" {
				if !(inv.Args[1] == "-trimpath") {
					t.Errorf("%s: unexpected go test invocation %v", target, inv.Args)
				}
				continue
			}
			out := inv.Args[3]
			pkg := inv.Args[4]
			calls.testCompile[pkg]++
			if prev, dup := seenTestArtifacts[out]; dup {
				t.Errorf("%s: artifact path %q reused for %q and %q; expected unique output path", target, out, prev, pkg)
			}
			seenTestArtifacts[out] = pkg
			assertTempArtifactCleaned(t, root, out)
		}
	}
	for _, target := range requiredCrossTargets {
		calls := perTarget[target]
		if calls.buildAll == 0 {
			t.Errorf("%s: missing go build -trimpath ./... invocation", target)
		}
		if calls.buildMain == 0 {
			t.Errorf("%s: missing go build -trimpath -o <tmp> ./cmd/1key invocation", target)
		}
		if calls.vet == 0 {
			t.Errorf("%s: missing go vet ./... invocation", target)
		}
		if calls.list == 0 {
			t.Errorf("%s: missing go list test-package discovery invocation", target)
		}
		for _, pkg := range fakeTestPackages {
			if calls.testCompile[pkg] == 0 {
				t.Errorf("%s: missing go test -c -o <tmp> %s invocation", target, pkg)
			}
		}
	}
	wantSummary := fmt.Sprintf("cross-platform compile checks passed: %d targets, %d binaries, %d test binaries",
		len(requiredCrossTargets), len(requiredCrossTargets), len(requiredCrossTargets)*len(fakeTestPackages))
	if !strings.Contains(scriptOutput, wantSummary) {
		t.Errorf("script output does not contain cross-check summary %q:\n%s", wantSummary, scriptOutput)
	}
}

// assertTempArtifactCleaned verifies an artifact path reported by the fake go
// shim was located outside the repository in a temporary directory that the
// script removed before exiting.
func assertTempArtifactCleaned(t *testing.T, root, artifact string) {
	t.Helper()
	cleanRoot := filepath.Clean(root)
	cleanArtifact := filepath.Clean(artifact)
	rel, err := filepath.Rel(cleanRoot, cleanArtifact)
	if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		t.Errorf("cross artifact %q was written inside the repository root %q; expected a temporary directory", artifact, root)
	}
	if _, err := os.Stat(artifact); !os.IsNotExist(err) {
		t.Errorf("cross artifact %q still exists after script completion (err=%v); temp cleanup did not run", artifact, err)
	}
	if _, err := os.Stat(filepath.Dir(artifact)); !os.IsNotExist(err) {
		t.Errorf("cross artifact directory %q still exists after script completion (err=%v); temp cleanup did not run", filepath.Dir(artifact), err)
	}
}

// TestCheckShCrossPlatformContract exercises scripts/check.sh with a fake go
// shim and verifies the full non-vacuous cross target matrix, per-target go
// vet, go test -c invocations, temp artifact placement and cleanup.
func TestCheckShCrossPlatformContract(t *testing.T) {
	sh := findSh(t)
	root := moduleRoot(t)
	binDir := t.TempDir()
	writeFakeGoShimSh(t, binDir)
	logPath := filepath.Join(t.TempDir(), "fake-go.log")

	baseEnv := envWithout(envWithPath(binDir, filepath.Dir(sh)), "GOOS", "GOARCH", "GOFLAGS", "GOWORK", "CROSS_CHECK_TIMEOUT_SECONDS", "FAKE_GO_LOG")
	env := appendEnv(baseEnv, map[string]string{"FAKE_GO_LOG": filepath.ToSlash(logPath)})

	cmd := exec.Command(sh, "scripts/check.sh")
	cmd.Dir = root
	cmd.Env = env
	output, err := cmd.CombinedOutput()
	text := string(output)
	if err != nil {
		t.Fatalf("scripts/check.sh failed under fake go shim: %v\n%s", err, text)
	}

	invocations := parseFakeGoLog(t, logPath)
	assertCrossMatrix(t, root, invocations, text)

	t.Logf("cross-platform check.sh contract OK: %d fake go invocations across %d targets (%d test packages each)",
		len(invocations), len(requiredCrossTargets), len(fakeTestPackages))
}

// TestCheckShCrossPlatformFailureContract verifies failures are not masked:
// compile failures propagate with a FAILED message and target, empty/missing
// test binaries are rejected even when go exits 0 (no fake PASS), a vacuous
// empty test-package list is rejected, timeouts abort, and temporary
// artifacts are cleaned in every failure mode.
func TestCheckShCrossPlatformFailureContract(t *testing.T) {
	sh := findSh(t)
	root := moduleRoot(t)

	cases := []struct {
		name        string
		failTarget  string
		failKind    string
		extraEnv    map[string]string
		wantText    []string
		maxDuration time.Duration
	}{
		{
			name:       "build failure propagates",
			failTarget: "linux/amd64",
			failKind:   "build",
			wantText:   []string{"FAILED:", "linux/amd64"},
		},
		{
			name:       "vet failure propagates",
			failTarget: "darwin/arm64",
			failKind:   "vet",
			wantText:   []string{"FAILED:", "darwin/arm64"},
		},
		{
			name:       "test compile failure propagates",
			failTarget: "darwin/amd64",
			failKind:   "test",
			wantText:   []string{"FAILED:", "darwin/amd64"},
		},
		{
			name: "empty test binary rejected (no fake PASS)",
			extraEnv: map[string]string{
				"FAKE_GO_ARTIFACT_MODE":      "empty",
				"FAKE_GO_ARTIFACT_FAIL_KIND": "test",
			},
			wantText: []string{"FAILED:", "no non-empty test binary"},
		},
		{
			name: "missing test binary rejected (no fake PASS)",
			extraEnv: map[string]string{
				"FAKE_GO_ARTIFACT_MODE":      "missing",
				"FAKE_GO_ARTIFACT_FAIL_KIND": "test",
			},
			wantText: []string{"FAILED:", "no non-empty test binary"},
		},
		{
			name: "empty cross binary rejected (no fake PASS)",
			extraEnv: map[string]string{
				"FAKE_GO_ARTIFACT_MODE":      "empty",
				"FAKE_GO_ARTIFACT_FAIL_KIND": "build",
			},
			wantText: []string{"FAILED:", "no non-empty artifact"},
		},
		{
			name:     "empty test package list rejected (non-vacuous)",
			extraEnv: map[string]string{"FAKE_GO_EMPTY_LIST": "1"},
			wantText: []string{"FAILED:", "no packages with test files"},
		},
		{
			name: "command timeout is enforced",
			extraEnv: map[string]string{
				"CROSS_CHECK_TIMEOUT_SECONDS": "1",
				"FAKE_GO_SLEEP_TARGET":        "windows/amd64",
				"FAKE_GO_SLEEP_KIND":          "build",
				"FAKE_GO_SLEEP_SECONDS":       "30",
			},
			wantText:    []string{"FAILED:", "timed out"},
			maxDuration: 15 * time.Second,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			binDir := t.TempDir()
			writeFakeGoShimSh(t, binDir)
			logPath := filepath.Join(t.TempDir(), "fake-go.log")

			baseEnv := envWithout(envWithPath(binDir, filepath.Dir(sh)), "GOOS", "GOARCH", "GOFLAGS", "GOWORK", "CROSS_CHECK_TIMEOUT_SECONDS", "FAKE_GO_LOG")
			overrides := map[string]string{"FAKE_GO_LOG": filepath.ToSlash(logPath)}
			if tc.failTarget != "" {
				overrides["FAKE_GO_FAIL_TARGET"] = tc.failTarget
				overrides["FAKE_GO_FAIL_KIND"] = tc.failKind
			}
			for key, value := range tc.extraEnv {
				overrides[key] = value
			}

			cmd := exec.Command(sh, "scripts/check.sh")
			cmd.Dir = root
			cmd.Env = appendEnv(baseEnv, overrides)
			// Redirect to a file rather than a pipe so a timed-out child does
			// not keep the test blocked on an inherited pipe descriptor.
			outPath := filepath.Join(t.TempDir(), "check.out")
			outFile, err := os.Create(outPath)
			if err != nil {
				t.Fatalf("create output file: %v", err)
			}
			cmd.Stdout = outFile
			cmd.Stderr = outFile

			start := time.Now()
			runErr := cmd.Run()
			elapsed := time.Since(start)
			_ = outFile.Close()
			outputBytes, _ := os.ReadFile(outPath)
			text := string(outputBytes)

			if runErr == nil {
				t.Fatalf("scripts/check.sh succeeded despite injected failure; expected non-zero exit\n%s", text)
			}
			for _, want := range tc.wantText {
				if !strings.Contains(text, want) {
					t.Errorf("failure output missing %q:\n%s", want, text)
				}
			}
			if tc.failTarget != "" {
				if strings.Contains(text, "cross-platform compile checks passed") {
					t.Errorf("script printed success summary despite failure:\n%s", text)
				}
				// Fail-fast: targets after the failing target must not run.
				invocations := parseFakeGoLog(t, logPath)
				failIdx := -1
				for i, target := range requiredCrossTargets {
					if target == tc.failTarget {
						failIdx = i
					}
				}
				for _, inv := range invocations {
					target := inv.GOOS + "/" + inv.GOARCH
					for i, candidate := range requiredCrossTargets {
						if i > failIdx && target == candidate {
							t.Errorf("target %s was invoked after failure in %s", target, tc.failTarget)
						}
					}
				}
			}
			// Any artifact paths created before the failure must be cleaned up.
			for _, inv := range parseFakeGoLog(t, logPath) {
				for i, arg := range inv.Args {
					if arg == "-o" && i+1 < len(inv.Args) {
						assertTempArtifactCleaned(t, root, inv.Args[i+1])
					}
				}
			}
			if tc.maxDuration > 0 && elapsed > tc.maxDuration {
				t.Errorf("script failure took %s, want <= %s (timeout not enforced)", elapsed, tc.maxDuration)
			}
		})
	}
}

// buildFakeGoBinary compiles the Go fake go shim once into dir, named
// go.exe on Windows and go elsewhere.
func buildFakeGoBinary(t *testing.T, dir string) string {
	t.Helper()
	srcDir := t.TempDir()
	srcPath := filepath.Join(srcDir, "main.go")
	if err := os.WriteFile(srcPath, []byte(fakeGoShimSource), 0o644); err != nil {
		t.Fatalf("write fake go source: %v", err)
	}
	name := "go"
	if runtime.GOOS == "windows" {
		name = "go.exe"
	}
	binPath := filepath.Join(dir, name)
	cmd := exec.Command("go", "build", "-trimpath", "-o", binPath, srcPath)
	cmd.Dir = srcDir
	cmd.Env = append(envWithout(os.Environ(), "GOOS", "GOARCH", "GOFLAGS", "GOWORK"),
		"CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOPROXY=off", "GOFLAGS=", "GOWORK=off")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build fake go binary: %v\n%s", err, out)
	}
	return binPath
}

func findPowerShell(t *testing.T) (string, []string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		candidates := []string{
			`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
		}
		if path, err := exec.LookPath("powershell"); err == nil {
			candidates = append([]string{path}, candidates...)
		}
		if path, err := exec.LookPath("pwsh"); err == nil {
			candidates = append(candidates, path)
		}
		for _, candidate := range candidates {
			if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
				return candidate, []string{"-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "scripts/check.ps1"}
			}
		}
		t.Skip("LOUD SKIP: no PowerShell (powershell.exe/pwsh) found; scripts/check.ps1 cross-platform contract is NOT verified on this host")
	}
	path, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("LOUD SKIP: no pwsh found; scripts/check.ps1 cross-platform contract is NOT verified on this host")
	}
	return path, []string{"-NoProfile", "-File", "scripts/check.ps1"}
}

// TestCheckPs1CrossPlatformContract exercises scripts/check.ps1 with a fake
// go executable (compiled from fakeGoShimSource) and verifies the same
// cross-target build/vet/test-compile matrix, temp cleanup, and failure
// propagation (including empty test binary rejection with no fake PASS).
func TestCheckPs1CrossPlatformContract(t *testing.T) {
	ps, psArgs := findPowerShell(t)
	root := moduleRoot(t)
	binDir := t.TempDir()
	buildFakeGoBinary(t, binDir)

	runScript := func(t *testing.T, extraEnv map[string]string) (string, error, string) {
		t.Helper()
		logPath := filepath.Join(t.TempDir(), "fake-go.log")
		baseEnv := envWithout(envWithPath(binDir, ""), "GOOS", "GOARCH", "GOFLAGS", "GOWORK", "CROSS_CHECK_TIMEOUT_SECONDS", "FAKE_GO_LOG")
		// Drop any trailing path separator added by envWithPath's empty shDir.
		baseEnv = appendEnv(baseEnv, map[string]string{"FAKE_GO_LOG": filepath.ToSlash(logPath)})
		for key, value := range extraEnv {
			baseEnv = appendEnv(baseEnv, map[string]string{key: value})
		}
		cmd := exec.Command(ps, psArgs...)
		cmd.Dir = root
		cmd.Env = baseEnv
		output, err := cmd.CombinedOutput()
		return logPath, err, string(output)
	}

	t.Run("success", func(t *testing.T) {
		logPath, err, text := runScript(t, nil)
		if err != nil {
			t.Fatalf("scripts/check.ps1 failed under fake go: %v\n%s", err, text)
		}
		invocations := parseFakeGoLog(t, logPath)
		assertCrossMatrix(t, root, invocations, text)
	})

	t.Run("build failure propagates", func(t *testing.T) {
		logPath, err, text := runScript(t, map[string]string{
			"FAKE_GO_FAIL_TARGET": "linux/arm64",
			"FAKE_GO_FAIL_KIND":   "build",
		})
		if err == nil {
			t.Fatalf("scripts/check.ps1 succeeded despite injected build failure\n%s", text)
		}
		if !strings.Contains(text, "FAILED:") || !strings.Contains(text, "linux/arm64") {
			t.Errorf("failure output missing FAILED/linux/arm64:\n%s", text)
		}
		invocations := parseFakeGoLog(t, logPath)
		for _, inv := range invocations {
			target := inv.GOOS + "/" + inv.GOARCH
			if target == "darwin/amd64" || target == "darwin/arm64" {
				t.Errorf("target %s invoked after failure in linux/arm64", target)
			}
			for i, arg := range inv.Args {
				if arg == "-o" && i+1 < len(inv.Args) {
					assertTempArtifactCleaned(t, root, inv.Args[i+1])
				}
			}
		}
	})

	t.Run("empty test binary rejected (no fake PASS)", func(t *testing.T) {
		logPath, err, text := runScript(t, map[string]string{
			"FAKE_GO_ARTIFACT_MODE":      "empty",
			"FAKE_GO_ARTIFACT_FAIL_KIND": "test",
		})
		if err == nil {
			t.Fatalf("scripts/check.ps1 succeeded with empty fake artifacts (fake PASS)\n%s", text)
		}
		if !strings.Contains(text, "FAILED:") || !strings.Contains(text, "no non-empty test binary") {
			t.Errorf("empty-artifact failure output missing expected message:\n%s", text)
		}
		for _, inv := range parseFakeGoLog(t, logPath) {
			for i, arg := range inv.Args {
				if arg == "-o" && i+1 < len(inv.Args) {
					assertTempArtifactCleaned(t, root, inv.Args[i+1])
				}
			}
		}
	})

	t.Run("command timeout is enforced", func(t *testing.T) {
		start := time.Now()
		logPath, err, text := runScript(t, map[string]string{
			"CROSS_CHECK_TIMEOUT_SECONDS": "1",
			"FAKE_GO_SLEEP_TARGET":        "windows/amd64",
			"FAKE_GO_SLEEP_KIND":          "build",
			"FAKE_GO_SLEEP_SECONDS":       "30",
		})
		elapsed := time.Since(start)
		if err == nil {
			t.Fatalf("scripts/check.ps1 succeeded despite timeout scenario\n%s", text)
		}
		if !strings.Contains(text, "FAILED:") || !strings.Contains(text, "timed out") {
			t.Errorf("timeout failure output missing FAILED/timed out:\n%s", text)
		}
		if elapsed > 20*time.Second {
			t.Errorf("timeout enforcement took %s, want <= 20s", elapsed)
		}
		for _, inv := range parseFakeGoLog(t, logPath) {
			for i, arg := range inv.Args {
				if arg == "-o" && i+1 < len(inv.Args) {
					assertTempArtifactCleaned(t, root, inv.Args[i+1])
				}
			}
		}
	})
}
