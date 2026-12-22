// Documentation regression checks for review findings.
package archtest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestReadmeDependencyAndToolchainClaims guards against stale README claims:
// the approved modernc SQLite dependency must be acknowledged, the old "no
// external module dependencies" scaffold claim must not return, and the
// transitive dependency-rule section must describe the MVP platform coverage
// and build-context limits.
func TestReadmeDependencyAndToolchainClaims(t *testing.T) {
	readmeBytes, err := os.ReadFile(filepath.Join(moduleRoot(t), "README.md"))
	if err != nil {
		t.Fatalf("read README.md: %v", err)
	}
	readme := string(readmeBytes)

	if strings.Contains(readme, "No external module dependencies are used") {
		t.Errorf("README.md still contains stale claim 'No external module dependencies are used'; go.mod has modernc.org/sqlite v1.64.0")
	}
	if !strings.Contains(readme, "modernc.org/sqlite") {
		t.Errorf("README.md does not mention the approved modernc.org/sqlite dependency")
	}
	if !strings.Contains(readme, "toolchain go1.27.5") {
		t.Errorf("README.md does not document the toolchain go1.27.5 pin")
	}
	for _, platform := range []string{"windows/amd64", "linux/amd64", "linux/arm64", "darwin/arm64"} {
		if !strings.Contains(readme, platform) {
			t.Errorf("README.md dependency/toolchain notes do not mention MVP platform %s", platform)
		}
	}
	if !strings.Contains(strings.ToLower(readme), "build context") {
		t.Errorf("README.md does not document the go list build-context scope/limits")
	}
	// Readers must learn that the program is not signed before they run it.
	if !strings.Contains(readme, "unknown publisher") || !strings.Contains(readme, "SHA256SUMS") {
		t.Errorf("README.md must say that the program is unsigned and how to check the download")
	}
}
