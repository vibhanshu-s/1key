package archtest

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every test that docs/SECURITY.md or docs/GOALS.md names as proof must exist,
// so a renamed or removed test cannot leave a claim without one.
func TestSecurityClaimsHaveTheirTests(t *testing.T) {
	root := moduleRoot(t)
	have := map[string]bool{}
	def := regexp.MustCompile(`(?m)^func ((?:Test|Fuzz)\w+)\(`)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && p != root && strings.HasPrefix(d.Name(), ".") {
			return filepath.SkipDir
		}
		if !strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p)
		for _, m := range def.FindAllSubmatch(b, -1) {
			have[string(m[1])] = true
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for file, atLeast := range map[string]int{"SECURITY.md": 40, "GOALS.md": 20} {
		doc, err := os.ReadFile(filepath.Join(root, "docs", file))
		if err != nil {
			t.Fatal(err)
		}
		named := regexp.MustCompile("`((?:Test|Fuzz)[A-Z]\\w*)").FindAllSubmatch(doc, -1)
		if len(named) < atLeast {
			t.Fatalf("only %d tests named: the pattern no longer fits docs/%s", len(named), file)
		}
		for _, m := range named {
			if !have[string(m[1])] {
				t.Errorf("docs/%s relies on %s, which does not exist", file, m[1])
			}
		}
	}
}
