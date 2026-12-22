package archtest

// R2 builtin print/println reference detection.
// R2 previously inspected only *ast.CallExpr whose Fun is an *ast.Ident, so
// function-value/reference uses such as `p := println; p(x)` or `var f = print`
// bypassed the raw-logging static rule. R2 now flags every non-selector
// reference to predeclared print/println identifiers in non-test non-cmd files
// while not flagging selectors, qualified names, declarations/field names or
// labels.

import (
	"strings"
	"testing"
)

func TestT041R2BuiltinPrintReferencesFlagged(t *testing.T) {
	cases := []struct {
		name   string
		src    string
		detail string
	}{
		{
			name:   "assigned println builtin",
			src:    "package gateway\nfunc use(any){}\nfunc f(x any){ p := println; p(x) }\n",
			detail: "println",
		},
		{
			name:   "var initializer print builtin",
			src:    "package gateway\nvar f = print\n",
			detail: "print",
		},
		{
			name:   "passed print builtin argument",
			src:    "package gateway\nfunc use(any){}\nfunc f(){ use(print) }\n",
			detail: "print",
		},
		{
			name:   "passed println builtin argument",
			src:    "package gateway\nfunc use(any){}\nfunc f(){ use(println) }\n",
			detail: "println",
		},
		{
			name:   "returned print builtin",
			src:    "package gateway\nfunc g() any { return print }\n",
			detail: "print",
		},
		{
			name:   "composite struct field value",
			src:    "package gateway\ntype S struct{ h any }\nvar _ = S{h: print}\n",
			detail: "print",
		},
		{
			name:   "composite slice value",
			src:    "package gateway\nvar _ = []any{println}\n",
			detail: "println",
		},
		{
			name:   "composite map value",
			src:    "package gateway\nvar _ = map[string]any{\"f\": print}\n",
			detail: "print",
		},
		{
			name:   "defer direct call",
			src:    "package gateway\nfunc f(){ defer print(\"x\") }\n",
			detail: "print",
		},
		{
			name:   "go direct call",
			src:    "package gateway\nfunc f(){ go println(\"x\") }\n",
			detail: "println",
		},
		{
			name:   "parenthesized print call",
			src:    "package gateway\nfunc f(x any){ (print)(x) }\n",
			detail: "print",
		},
		{
			name:   "reference in closure return",
			src:    "package gateway\nvar f = func() any { return println }\n",
			detail: "println",
		},
		{
			name: "reference despite local declaration name",
			// Conservative fail-closed decision: a declaration named print is
			// not itself flagged, but references to the name are still flagged
			// in R2 scope so shadowing cannot hide a raw-output path.
			src:    "package gateway\nfunc print(x any) {}\nfunc f(x any){ print(x) }\n",
			detail: "print",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			violations, _ := scanTree(t, map[string]string{"internal/gateway/bad.go": tc.src})
			if !hasViolation(violations, "internal/gateway/bad.go", "R2", tc.detail) {
				t.Fatalf("expected R2 violation detail containing %q; got %s", tc.detail, formatViolations(violations))
			}
			for _, v := range violations {
				if v.Rule == "R2" && v.File == "internal/gateway/bad.go" && v.Line <= 0 {
					t.Errorf("R2 violation missing line number: %+v", v)
				}
			}
		})
	}
}

func TestT041R2BuiltinNonReferencesNotFlagged(t *testing.T) {
	files := map[string]string{
		"internal/gateway/selectors.go": strings.Join([]string{
			"package gateway",
			"type T struct{}",
			"func (T) print(){}",
			"type S struct{ print func() }",
			"func f(t T, s S, v S) any { t.print(); s.print(); return v }",
		}, "\n") + "\n",
		"internal/gateway/fieldsel.go":    "package gateway\ntype F struct{ print int }\nfunc f(x F) int { return x.print }\n",
		"internal/gateway/complitkey.go":  "package gateway\ntype K struct{ print any }\nvar _ = K{print: 1}\n",
		"internal/gateway/labels.go":      "package gateway\nfunc f(){ print: for { break print } }\n",
		"internal/gateway/qualified.go":   "package gateway\nimport print \"example.com/lib\"\nfunc f(){ print.Do() }\n",
		"internal/gateway/nested_test.go": "package gateway\nvar _ = print\nvar _ = println\n",
		"cmd/1api/main.go":                "package main\nfunc main(){ p := println; p(\"ok\"); var f = print; f(\"ok\") }\n",
	}
	root := writeTree(t, files)
	violations, stats, err := findLoggingViolations(root)
	if err != nil {
		t.Fatalf("findLoggingViolations: %v", err)
	}
	if len(violations) != 0 {
		t.Fatalf("non-reference builtin uses flagged unexpectedly: %s", formatViolations(violations))
	}
	if stats.Total != len(files) {
		t.Fatalf("scanned files = %d, want %d", stats.Total, len(files))
	}

	// A declaration alone is not a reference; using the declared name later in
	// R2 scope is conservatively flagged (documented shadowing decision).
	declOnly, _ := scanTree(t, map[string]string{
		"internal/gateway/declonly.go": "package gateway\ntype print int\ntype println int\nfunc printFn(print int, println int) int { return 0 }\n",
	})
	if len(declOnly) != 0 {
		t.Fatalf("declaration/parameter/type names flagged unexpectedly: %s", formatViolations(declOnly))
	}
	shadowUse, _ := scanTree(t, map[string]string{
		"internal/gateway/shadow.go": "package gateway\nvar print = 1\nfunc f(){ _ = print }\n",
	})
	if !hasViolation(shadowUse, "internal/gateway/shadow.go", "R2", "print") {
		t.Fatalf("conservative shadowed-name reference was not flagged: %s", formatViolations(shadowUse))
	}

	// Test files and cmd/ remain exempt from R2 for function-value references.
	exempt, _ := scanTree(t, map[string]string{
		"internal/gateway/exempt_test.go": "package gateway\nvar _ = print\nvar _ = println\n",
		"cmd/1api/main.go":                "package main\nfunc main(){ p := println; p(\"ok\"); f := print; f(\"ok\") }\n",
	})
	if len(exempt) != 0 {
		t.Fatalf("test/cmd R2 exemptions flagged: %s", formatViolations(exempt))
	}
}

func TestT041R2BuiltinSyntheticViolationAndNonVacuousScan(t *testing.T) {
	// One violating file and one clean file must yield exactly the violating
	// R2 finding while still scanning both files (non-vacuous).
	violations, stats := scanTree(t, map[string]string{
		"internal/gateway/bad.go":  "package gateway\nfunc use(any){}\nfunc f(){ p := println; p(\"secret\"); use(print) }\n",
		"internal/gateway/good.go": "package gateway\ntype T struct{}\nfunc (T) print(){}\nfunc f(t T){ t.print() }\n",
	})
	if stats.Total != 2 {
		t.Fatalf("scanned files = %d, want 2", stats.Total)
	}
	if !hasViolation(violations, "internal/gateway/bad.go", "R2", "println") ||
		!hasViolation(violations, "internal/gateway/bad.go", "R2", "print") {
		t.Fatalf("synthetic function-value print/println violation not detected: %s", formatViolations(violations))
	}
	for _, v := range violations {
		if v.File == "internal/gateway/good.go" {
			t.Errorf("clean selector/method file produced violation: %+v", v)
		}
	}
}
