package onekey

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// FuzzWriteEnvVars: for any existing .env content, after writing our vars
// each appears with our value (never a stale one), and every other line of
// the input survives byte-for-byte.
func FuzzWriteEnvVars(f *testing.F) {
	f.Add("A=1\nOPENAI_API_KEY=old\n# c\n")
	f.Add("export OPENAI_API_KEY = x\r\nB=2")
	f.Add("")
	f.Add("OPENAI_API_KEY=a\nOPENAI_API_KEY=b\n")
	f.Add("X=" + strings.Repeat("y", 70000) + "\nZ=1\n")
	f.Add("A=\"multi\nOPENAI_API_KEY=inside\"\nexport\tOPENAI_BASE_URL=o\n  OPENAI_API_KEY=x\n")
	f.Add("A=1\nOPENAI_API_KEY=\"{\n  \\\"k\\\": \\\"S\\\"\n}\"\nB=2\n")
	f.Fuzz(func(t *testing.T, existing string) {
		if strings.ContainsRune(existing, 0) || len(existing) > 1<<17 {
			return
		}
		dir := t.TempDir()
		path := filepath.Join(dir, ".env")
		if err := os.WriteFile(path, []byte(existing), 0o600); err != nil {
			t.Fatal(err)
		}
		vars := map[string]string{"OPENAI_API_KEY": "1k_" + strings.Repeat("a", 48), "OPENAI_BASE_URL": "http://127.0.0.1:4777/openai/v1"}
		if err := writeEnvVars(path, vars); err != nil {
			return
		}
		b, _ := os.ReadFile(path)
		outLines := map[string]bool{}
		for _, l := range strings.Split(string(b), "\n") {
			outLines[l] = true
		}
		// Every input line that is not one of our assignments survives exactly.
		inLines := strings.Split(strings.TrimSuffix(existing, "\n"), "\n")
		assigns := topLevelAssignments(inLines)
		replaced := map[int]bool{} // lines of our vars' values (incl. continuations)
		for i, a := range assigns {
			if vars[a.name] != "" {
				for j := i; j <= a.endLine; j++ {
					replaced[j] = true
				}
			}
		}
		for i, l := range inLines {
			// Only TOP-LEVEL assignments of our vars may change.
			if replaced[i] {
				continue
			}
			if !outLines[l] && l != "" {
				t.Fatalf("line lost: %q", l)
			}
		}
		// Reference parse: every top-level variable we did not set keeps its
		// exact (possibly multi-line) value text.
		valueOf := func(lines []string) map[string]string {
			m := map[string]string{}
			for i, a := range topLevelAssignments(lines) {
				if vars[a.name] == "" {
					m[a.name+"@"+strings.TrimSuffix(lines[i], "\r")] = strings.Join(lines[i:a.endLine+1], "\n")
				}
			}
			return m
		}
		before := valueOf(inLines)
		after := valueOf(strings.Split(strings.TrimSuffix(string(b), "\n"), "\n"))
		for k, v := range before {
			if after[k] != v {
				t.Fatalf("value of %q changed: %q -> %q", k, v, after[k])
			}
		}
		outAll := strings.Split(string(b), "\n")
		outAssign := topLevelAssignments(outAll)
		for k, v := range vars {
			n := 0
			for i, l := range outAll {
				body := strings.TrimSuffix(l, "\r")
				if a, ok := outAssign[i]; ok && a.name == k {
					if body[a.nameStart:] != k+"="+v {
						t.Fatalf("stale assignment %q", l)
					}
					n++
				}
			}
			if n < 1 {
				t.Fatalf("%s missing", k)
			}
		}
	})
}

// FuzzMatchKeys: never panics; reported spans are in range and every
// reported span is itself a key-shaped string.
func FuzzMatchKeys(f *testing.F) {
	f.Add("OPENAI_API_KEY=sk-proj-AAAAAAAAAAAAAAAAAAAAAAAA and AIza" + strings.Repeat("x", 35))
	f.Add("sk-ant-api03-" + strings.Repeat("z", 30))
	f.Fuzz(func(t *testing.T, line string) {
		for _, m := range matchKeys(line) {
			if m[1] < 0 || m[2] > len(line) || m[1] >= m[2] {
				t.Fatalf("bad span %v", m)
			}
			if !keyPatterns[m[0]].re.MatchString(line[m[1]:m[2]]) {
				t.Fatalf("span not a key: %q", line[m[1]:m[2]])
			}
		}
	})
}

// FuzzRenderEnvVars (pure, fast): when a top-level variable
// is replaced, no line of its old value survives in the output, and the
// output re-parses with the variable set to the new value.
func FuzzRenderEnvVars(f *testing.F) {
	f.Add("A=1\nK=\"{\n  SECRETPART\n}\"\nB=2\n")
	f.Add("K='x\ny'\nK=z\n")
	f.Add("export\tK = `a\nb`")
	f.Fuzz(func(t *testing.T, in string) {
		if len(in) > 1<<14 || strings.ContainsRune(in, 0) {
			return
		}
		lines := strings.Split(strings.TrimSuffix(in, "\n"), "\n")
		var oldLines []string
		for i, a := range topLevelAssignments(lines) {
			if a.name == "K" {
				for j := i + 1; j <= a.endLine; j++ {
					if strings.TrimSpace(lines[j]) != "" {
						oldLines = append(oldLines, lines[j])
					}
				}
			}
		}
		out, err := renderEnvVars("f", in, map[string]string{"K": "NEWVALUE"})
		if err != nil {
			return
		}
		outLines := strings.Split(out, "\n")
		outSet := map[string]int{}
		for _, l := range outLines {
			outSet[l]++
		}
		inSet := map[string]int{}
		for _, l := range lines {
			inSet[l]++
		}
		for _, ol := range oldLines {
			// A continuation line may survive only as many times as it also
			// appears elsewhere in the input outside K's value.
			if outSet[ol] > inSet[ol]-1 {
				t.Fatalf("continuation line of replaced value survived: %q", ol)
			}
		}
		found := false
		for i, a := range topLevelAssignments(strings.Split(strings.TrimSuffix(out, "\n"), "\n")) {
			if a.name == "K" {
				found = true
				l := strings.TrimSuffix(outLines[i], "\r")
				if l[a.nameStart:] != "K=NEWVALUE" {
					t.Fatalf("K not set: %q", l)
				}
			}
		}
		if !found {
			t.Fatal("K missing after render")
		}
	})
}
