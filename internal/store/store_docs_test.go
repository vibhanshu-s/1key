package store

// Phase 1 close-out: ADR005-E9 metadata-at-rest guidance verification (docs-check only).
// The owner decision (2026-12-16) records non-secret metadata as plaintext at
// rest by default with operator OS full-disk-encryption guidance and no
// field encryption/SQLCipher in the MVP. This test checks the dedicated E9
// section in docs/STORE.md (not an incidental "NOT RUN" elsewhere) and fails
// if that section/guidance or its status is removed or weakened. Synthetic negative self-checks verify the section
// check rejects unrelated text and an emptied E9 section.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// markdownSection extracts the content of a level-2 markdown section starting
// at a heading prefix (same line) up to the next level-2 heading.
func markdownSection(doc, headingPrefix string) (string, bool) {
	lines := strings.Split(doc, "\n")
	start := -1
	for i, line := range lines {
		if strings.HasPrefix(line, headingPrefix) {
			start = i
			break
		}
	}
	if start < 0 {
		return "", false
	}
	end := len(lines)
	for i := start + 1; i < len(lines); i++ {
		if strings.HasPrefix(lines[i], "## ") {
			end = i
			break
		}
	}
	return strings.Join(lines[start:end], "\n"), true
}

func e9SectionGuidanceIssues(doc string) []string {
	section, ok := markdownSection(doc, "## Non-secret metadata at rest")
	if !ok {
		return []string{"missing dedicated ADR005-E9 plaintext-metadata section heading"}
	}
	var issues []string
	for _, want := range []string{
		"ADR005-E9",
		"RR-07",
		"plaintext SQLite",
		"No field encryption or SQLCipher",
		"full-disk encryption",
		"BitLocker",
		"FileVault",
		"LUKS",
		"not a guarantee",
		"VLT-01/INV-05",
		"NOT RUN",
	} {
		if !strings.Contains(section, want) {
			issues = append(issues, "ADR005-E9 metadata-at-rest section missing required guidance/status "+want)
		}
	}
	return issues
}

func TestADR005E9PlaintextMetadataGuidanceDocumented(t *testing.T) {
	root := storeModuleRoot(t)
	data, err := os.ReadFile(filepath.Join(root, "docs", "STORE.md"))
	if err != nil {
		t.Fatalf("read docs/STORE.md: %v", err)
	}
	if issues := e9SectionGuidanceIssues(string(data)); len(issues) > 0 {
		t.Fatalf("docs/STORE.md ADR005-E9 guidance check failed: %v", issues)
	}

	// Negative self-check 1: guidance tokens and "NOT RUN" elsewhere in the
	// document must not satisfy the E9 section check when the section is
	// missing.
	noSection := "# doc\n\nNOT RUN plaintext full-disk encryption BitLocker FileVault LUKS not a guarantee No field encryption or SQLCipher VLT-01/INV-05 RR-07 ADR005-E9\n\n## Baseline\n"
	if issues := e9SectionGuidanceIssues(noSection); len(issues) == 0 {
		t.Fatal("negative self-check failed: unrelated document text satisfied the E9 section check")
	}

	// Negative self-check 2: an E9 section that lost the guidance/status text
	// (for example E9 text removed) must fail even if the heading remains.
	emptiedSection := "# doc\n\n## Non-secret metadata at rest (ADR005-E9 / RR-07)\n\nNOT RUN only\n\n## Next\n"
	if issues := e9SectionGuidanceIssues(emptiedSection); len(issues) == 0 {
		t.Fatal("negative self-check failed: emptied E9 section passed the guidance check")
	}
}
