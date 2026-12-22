// Contract tests for scripts/check.sh minimum Go toolchain enforcement.
//
// ADR-003 owner decision 2026-12-16: Go 1.27.5+ is required,
// GOTOOLCHAIN=local, and scripts/check.sh must fail clearly below 1.27.5
// before running build/vet/test.
package archtest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// findSh locates a POSIX sh interpreter. On Windows, Git supplies sh.exe but
// does not add it to PATH by default.
func findSh(t *testing.T) string {
	t.Helper()
	if path, err := exec.LookPath("sh"); err == nil {
		return path
	}
	candidates := []string{`C:\Program Files\Git\usr\bin\sh.exe`, `C:\Program Files\Git\bin\bash.exe`}
	for _, base := range []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)"), os.Getenv("LOCALAPPDATA")} {
		if base == "" {
			continue
		}
		candidates = append(candidates,
			filepath.Join(base, "Git", "usr", "bin", "sh.exe"),
			filepath.Join(base, "Git", "bin", "bash.exe"),
			filepath.Join(base, "Programs", "Git", "usr", "bin", "sh.exe"),
		)
	}
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	t.Skip("LOUD SKIP: no POSIX sh interpreter found (install Git for Windows or sh); scripts/check.sh minimum-version contract is NOT verified on this host")
	return ""
}

// envWithPath returns os.Environ() with PATH prepended by binDir and shDir
// (so shell utilities such as dirname are found), dropping any inherited PATH
// entry.
func envWithPath(binDir, shDir string) []string {
	env := make([]string, 0, len(os.Environ())+1)
	for _, entry := range os.Environ() {
		key := entry
		if idx := strings.IndexByte(entry, '='); idx >= 0 {
			key = entry[:idx]
		}
		if strings.EqualFold(key, "PATH") {
			continue
		}
		env = append(env, entry)
	}
	sep := string(os.PathListSeparator)
	return append(env, "PATH="+binDir+sep+shDir+sep+os.Getenv("PATH"))
}

// writeFakeGo writes a shell script named "go" that reports the given version
// string for "go version" and otherwise simulates the minimal successes the
// check script needs (package list, build -o and test -c artifacts) without
// running a real build.
func writeFakeGo(t *testing.T, dir, goVersion string) {
	t.Helper()
	content := `#!/bin/sh
if [ "${1-}" = "version" ]; then
    echo "go version ` + goVersion + ` windows/amd64"
    exit 0
fi
if [ "${1-}" = "list" ]; then
    printf '%s\n' '1api.local/core/internal/example'
    exit 0
fi
write_fake_artifact() {
    mkdir -p "$(dirname "$1")" || exit 1
    printf 'fake' > "$1"
}
if [ "${1-}" = "test" ] && [ "${2-}" = "-c" ] && [ "${3-}" = "-o" ]; then
    write_fake_artifact "$4"
    exit $?
fi
if [ "${1-}" = "build" ]; then
    prev=""
    for arg in "$@"; do
        if [ "$prev" = "-o" ]; then
            write_fake_artifact "$arg"
            exit $?
        fi
        prev="$arg"
    done
fi
exit 0
`
	path := filepath.Join(dir, "go")
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatalf("write fake go shim: %v", err)
	}
}

// TestCheckShRequiresGo1275 verifies scripts/check.sh rejects Go versions
// below 1.27.5 with a clear message before build/vet/test, and accepts
// 1.27.5 and newer versions (using a fake go shim so no real build runs).
func TestCheckShRequiresGo1275(t *testing.T) {
	sh := findSh(t)
	root := moduleRoot(t)

	cases := []struct {
		name      string
		goVersion string
		wantOK    bool
	}{
		{name: "1.27.1 rejected", goVersion: "go1.27.1", wantOK: false},
		{name: "1.27.4 rejected", goVersion: "go1.27.4", wantOK: false},
		{name: "1.27.5rc1 rejected", goVersion: "go1.27.5rc1", wantOK: false},
		{name: "1.27.5-beta1 rejected", goVersion: "go1.27.5-beta1", wantOK: false},
		{name: "1.27.5-devel rejected", goVersion: "go1.27.5-devel", wantOK: false},
		{name: "1.28.0rc1 rejected", goVersion: "go1.28.0rc1", wantOK: false},
		{name: "1.27.5 accepted", goVersion: "go1.27.5", wantOK: true},
		{name: "1.27.10 accepted", goVersion: "go1.27.10", wantOK: true},
		{name: "1.28.0 accepted", goVersion: "go1.28.0", wantOK: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			binDir := t.TempDir()
			writeFakeGo(t, binDir, tc.goVersion)

			cmd := exec.Command(sh, "scripts/check.sh")
			cmd.Dir = root
			cmd.Env = envWithPath(binDir, filepath.Dir(sh))
			output, err := cmd.CombinedOutput()
			text := string(output)

			if tc.wantOK {
				if err != nil {
					t.Fatalf("scripts/check.sh rejected %s: %v\n%s", tc.goVersion, err, text)
				}
				return
			}

			if err == nil {
				t.Fatalf("scripts/check.sh accepted unsupported %s; expected non-zero exit with clear Go 1.27.5+ requirement message\n%s", tc.goVersion, text)
			}
			if !strings.Contains(text, "Go 1.27.5+") || !strings.Contains(text, "required") {
				t.Errorf("scripts/check.sh failure message is not clear about Go 1.27.5+ requirement:\n%s", text)
			}
			if strings.Contains(text, "== go build") || strings.Contains(text, "== go vet") || strings.Contains(text, "== go test") {
				t.Errorf("scripts/check.sh ran build/vet/test despite unsupported %s:\n%s", tc.goVersion, text)
			}
		})
	}
}
