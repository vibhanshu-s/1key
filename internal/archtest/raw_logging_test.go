package archtest

// Static raw-logging boundary tests per 1API_REDACTION_DENY_DEFAULT_DESIGN.md
// §12.4: rules R1-R5 for INV-01/VLT-11/VLT-03/AC-VLT-11/AC-VLT-03/
// PT-VLT-11/PT-VLT-03/ADR-011 and ADR003-E8.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const rawLoggingCitation = "INV-01/VLT-11/AC-VLT-11/ADR-011 (T030)"

// writeTree writes synthetic Go fixture files below a fresh temp root.
func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		abs := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", abs, err)
		}
		if err := os.WriteFile(abs, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", abs, err)
		}
	}
	return root
}

func scanTree(t *testing.T, files map[string]string) ([]loggingViolation, loggingScanStats) {
	t.Helper()
	root := writeTree(t, files)
	violations, stats, err := findLoggingViolations(root)
	if err != nil {
		t.Fatalf("findLoggingViolations: %v", err)
	}
	return violations, stats
}

func hasViolation(violations []loggingViolation, file, rule, detailSubstr string) bool {
	for _, v := range violations {
		if v.File == file && v.Rule == rule && strings.Contains(v.Detail, detailSubstr) {
			return true
		}
	}
	return false
}

func formatViolations(violations []loggingViolation) string {
	var b strings.Builder
	for _, v := range violations {
		b.WriteString(v.File + ":" + v.Rule + " " + v.Detail + "; ")
	}
	return b.String()
}

// TestRawLoggingRulesLive runs R1-R5 over the real module and requires
// non-vacuous scan counts for key directories.
func TestRawLoggingRulesLive(t *testing.T) {
	root := moduleRoot(t)
	violations, stats, err := findLoggingViolations(root)
	if err != nil {
		t.Fatalf("scan module for raw-logging rules: %v", err)
	}
	if stats.Total == 0 {
		t.Fatal("raw-logging scan scanned zero files; rule would pass vacuously")
	}
	requiredDirs := []string{
		"cmd/1key",
		"internal/logx",
		"internal/redaction",
		"internal/archtest",
		"internal/gateway",
		"internal/onekey",
		"internal/browser",
		"internal/frame",
		"internal/store",
		"internal/egress",
	}
	for _, dir := range requiredDirs {
		if stats.ByDir[dir] == 0 {
			t.Errorf("required directory %q has zero Go files scanned; rule would pass vacuously", dir)
		}
	}
	if len(violations) > 0 {
		for _, v := range violations {
			t.Errorf("%s:%d: rule %s violation: %s [%s]",
				v.File, v.Line, v.Rule, v.Detail, rawLoggingCitation)
		}
		t.Fatalf("raw-logging rules R1-R5 FAILED: %d violation(s) [%s]", len(violations), rawLoggingCitation)
	}
	t.Logf("raw-logging rules R1-R5 OK: scanned %d Go files; key counts: cmd/1key=%d internal/logx=%d internal/redaction=%d internal/gateway=%d internal/onekey=%d (%s)",
		stats.Total, stats.ByDir["cmd/1key"], stats.ByDir["internal/logx"], stats.ByDir["internal/redaction"],
		stats.ByDir["internal/gateway"], stats.ByDir["internal/onekey"], rawLoggingCitation)
}

func TestRawLoggingRulesNegativeImportsAndDotImports(t *testing.T) {
	cases := []struct {
		name   string
		file   string
		src    string
		rule   string
		detail string
	}{
		{"R1 log/slog", "internal/gateway/bad.go", "package gateway\nimport \"log/slog\"\nvar _ = slog.Default\n", "R1", "log/slog"},
		{"R1 log", "internal/gateway/bad.go", "package gateway\nimport \"log\"\nvar _ = log.Print\n", "R1", "log"},
		{"R1 log/syslog", "internal/gateway/bad.go", "package gateway\nimport \"log/syslog\"\nvar _ = syslog.New\n", "R1", "log/syslog"},
		{"R1 aliased slog", "internal/gateway/bad.go", "package gateway\nimport s \"log/slog\"\nvar _ = s.Default\n", "R1", "log/slog"},
		{"R1 test file slog", "internal/gateway/bad_test.go", "package gateway\nimport \"log/slog\"\nvar _ = slog.Default\n", "R1", "log/slog"},
		{"R1 cmd no exception", "cmd/1api/main.go", "package main\nimport \"log/slog\"\nvar _ = slog.Default\n", "R1", "log/slog"},
		{"R3 dot fmt", "internal/gateway/dot.go", "package gateway\nimport . \"fmt\"\nvar _ = Sprintf\n", "R3", "fmt"},
		{"R3 dot os", "internal/gateway/dot_test.go", "package gateway\nimport . \"os\"\nvar _ = Stderr\n", "R3", "os"},
		{"R3 dot log", "internal/gateway/dot2.go", "package gateway\nimport . \"log\"\nvar _ = Print\n", "R3", "log"},
		{"R3 dot slog", "internal/gateway/dot3.go", "package gateway\nimport . \"log/slog\"\nvar _ = Default\n", "R3", "log/slog"},
		{"R3 dot syslog", "internal/gateway/dot4.go", "package gateway\nimport . \"log/syslog\"\nvar _ = New\n", "R3", "log/syslog"},
		{"R4 os in logx", "internal/logx/bad.go", "package logx\nimport \"os\"\nvar _ = os.Stderr\n", "R4", "os"},
		{"R4 net/http in logx", "internal/logx/bad.go", "package logx\nimport \"net/http\"\nvar _ = http.MethodGet\n", "R4", "net/http"},
		{"R4 reflect in logx", "internal/logx/bad.go", "package logx\nimport \"reflect\"\nvar _ = reflect.TypeOf\n", "R4", "reflect"},
		{"R4 third-party in logx", "internal/logx/bad.go", "package logx\nimport \"example.com/logger\"\nvar _ = logger.X\n", "R4", "example.com/logger"},
		{"R5 zap", "internal/gateway/bad.go", "package gateway\nimport \"go.uber.org/zap\"\nvar _ = zap.NewNop\n", "R5", "go.uber.org/zap"},
		{"R5 zap subpackage", "internal/gateway/sub.go", "package gateway\nimport \"go.uber.org/zap/zapcore\"\nvar _ = zapcore.InfoLevel\n", "R5", "go.uber.org/zap/zapcore"},
		{"R5 zerolog", "internal/gateway/bad.go", "package gateway\nimport \"github.com/rs/zerolog\"\nvar _ = zerolog.New\n", "R5", "github.com/rs/zerolog"},
		{"R5 logrus test", "internal/gateway/bad_test.go", "package gateway\nimport \"github.com/sirupsen/logrus\"\nvar _ = logrus.Info\n", "R5", "github.com/sirupsen/logrus"},
		{"R5 log15", "internal/gateway/bad.go", "package gateway\nimport \"github.com/inconshreveable/log15\"\nvar _ = log15.Root\n", "R5", "github.com/inconshreveable/log15"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			violations, _ := scanTree(t, map[string]string{tc.file: tc.src})
			if !hasViolation(violations, tc.file, tc.rule, tc.detail) {
				t.Fatalf("expected %s violation with detail containing %q; got %s", tc.rule, tc.detail, formatViolations(violations))
			}
		})
	}
}

func TestRawLoggingRulesNegativeR2PrimitivesAndReferences(t *testing.T) {
	cases := []struct {
		name   string
		file   string
		src    string
		detail string
	}{
		{"fmt.Println call", "internal/gateway/bad.go", "package gateway\nimport \"fmt\"\nfunc f(){fmt.Println(\"x\")}\n", "fmt.Println"},
		{"fmt.Fprintf os.Stderr", "internal/gateway/bad.go", "package gateway\nimport (\"fmt\";\"os\")\nfunc f(){fmt.Fprintf(os.Stderr, \"x\")}\n", "fmt.Fprintf"},
		{"os.Stderr select", "internal/gateway/bad.go", "package gateway\nimport \"os\"\nfunc f(){_, _ = os.Stderr.Write(nil)}\n", "os.Stderr"},
		{"io.Copy os.Stdout", "internal/gateway/bad.go", "package gateway\nimport (\"io\";\"os\")\nfunc f(){_, _ = io.Copy(os.Stdout, nil)}\n", "os.Stdout"},
		{"aliased os", "internal/gateway/bad.go", "package gateway\nimport o \"os\"\nvar _ = o.Stderr\n", "os.Stderr"},
		{"builtin println", "internal/gateway/bad.go", "package gateway\nfunc f(){println(\"x\")}\n", "println"},
		{"builtin print", "internal/gateway/bad.go", "package gateway\nfunc f(){print(\"x\")}\n", "print"},
		{"R2 function value assignment", "internal/gateway/bad.go", "package gateway\nimport \"fmt\"\nfunc f(){p := fmt.Println; p(\"x\")}\n", "fmt.Println"},
		{"R2 aliased fmt call", "internal/gateway/bad.go", "package gateway\nimport f \"fmt\"\nfunc f(){f.Println(\"x\")}\n", "fmt.Println"},
		{"R2 var initializer", "internal/gateway/bad.go", "package gateway\nimport \"fmt\"\nvar _ = fmt.Printf\n", "fmt.Printf"},
		{"R2 passed function value Fprintln", "internal/gateway/bad.go", "package gateway\nimport \"fmt\"\nfunc use(any){}\nfunc f(){use(fmt.Fprintln)}\n", "fmt.Fprintln"},
		{"R2 passed function value Print", "internal/gateway/bad.go", "package gateway\nimport \"fmt\"\nfunc use(any){}\nfunc f(){use(fmt.Print)}\n", "fmt.Print"},
		{"R2 struct field initializer", "internal/gateway/bad.go", "package gateway\nimport \"fmt\"\ntype S struct{ h any }\nvar _ = S{h: fmt.Println}\n", "fmt.Println"},
		{"R2 logx non-test not exempt", "internal/logx/bad.go", "package logx\nimport \"fmt\"\nfunc f(){fmt.Println(\"x\")}\n", "fmt.Println"},
		{"R2 redaction non-test not exempt", "internal/redaction/bad.go", "package redaction\nimport \"os\"\nvar _ = os.Stderr\n", "os.Stderr"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			violations, _ := scanTree(t, map[string]string{tc.file: tc.src})
			if !hasViolation(violations, tc.file, "R2", tc.detail) {
				t.Fatalf("expected R2 violation detail containing %q; got %s", tc.detail, formatViolations(violations))
			}
			for _, v := range violations {
				if v.Rule == "R2" && v.File == tc.file && v.Line <= 0 {
					t.Errorf("R2 violation missing line number: %+v", v)
				}
			}
		})
	}
}

func TestRawLoggingRulesPositiveSelfChecks(t *testing.T) {
	files := map[string]string{
		"cmd/1api/main.go":                "package main\nimport (\"fmt\";\"os\")\nfunc main(){fmt.Println(\"ok\"); fmt.Fprintf(os.Stderr, \"ok\"); _, _ = os.Stderr.Write(nil); println(\"ok\"); _ = fmt.Sprintf(\"%s\", \"x\")}\n",
		"cmd/1api/nested/sub.go":          "package nested\nimport \"fmt\"\nfunc f(){fmt.Print(\"ok\")}\n",
		"internal/gateway/good_test.go":   "package gateway\nimport (\"fmt\";\"os\")\nfunc f(){fmt.Println(\"ok\"); fmt.Fprintf(os.Stderr, \"ok\"); _ = os.Stderr; println(\"ok\")}\n",
		"internal/store/store_test.go":    "package store\nimport (\"fmt\";\"os\")\nfunc f(){fmt.Println(\"HELPER_OK\"); fmt.Fprintf(os.Stderr, \"x\")}\n",
		"internal/egress/egress_test.go":  "package egress\nimport (\"fmt\";\"os\")\nfunc f(){fmt.Fprintln(os.Stderr, \"x\")}\n",
		"internal/logx/good.go":           "package logx\nimport (\n\t_ \"bytes\"\n\t_ \"encoding/json\"\n\t_ \"errors\"\n\t_ \"io\"\n\t_ \"log\"\n\t_ \"strings\"\n\t_ \"sync\"\n\t_ \"time\"\n\t_ \"unicode/utf8\"\n\t_ \"1api.local/core/internal/redaction\"\n)\nfunc f(){}\n",
		"internal/logx/good_test.go":      "package logx\nimport (\"fmt\";\"os\")\nfunc f(){fmt.Println(\"ok\"); _ = os.Stderr}\n",
		"internal/redaction/good.go":      "package redaction\nimport (\"fmt\";\"log/slog\")\nvar _ = slog.Default\nfunc f(){_ = fmt.Sprintf(\"x\")}\n",
		"internal/redaction/good_test.go": "package redaction\nimport \"log/slog\"\nvar _ = slog.Default\n",
		"internal/gateway/ok.go":          "package gateway\nimport (\n\t\"fmt\"\n\t_ \"modernc.org/sqlite\"\n)\nvar _ = fmt.Sprintf(\"ok\")\n",
		// Skipped directories: all contain violating constructs that must not be scanned.
		"testdata/bad.go":                  "package testdata\nimport \"log/slog\"\nvar _ = slog.Default\nfunc f(){println(\"x\")}\n",
		"vendor/bad.go":                    "package vendor\nimport . \"fmt\"\nvar _ = Println\n",
		".hidden/bad.go":                   "package hidden\nimport \"log/slog\"\nvar _ = slog.Default\n",
		"internal/gateway/testdata/bad.go": "package testdata\nimport \"log\"\nvar _ = log.Print\n",
		"internal/.secret/bad.go":          "package secret\nimport \"log/slog\"\nvar _ = slog.Default\n",
	}
	root := writeTree(t, files)
	violations, stats, err := findLoggingViolations(root)
	if err != nil {
		t.Fatalf("findLoggingViolations: %v", err)
	}
	if len(violations) > 0 {
		t.Fatalf("positive self-check produced unexpected violations: %s", formatViolations(violations))
	}
	if stats.Total != 10 {
		t.Fatalf("scanned files = %d, want 10 (skipped testdata/vendor/hidden dirs not counted)", stats.Total)
	}
	if stats.ByDir["testdata"] != 0 || stats.ByDir["vendor"] != 0 || stats.ByDir[".hidden"] != 0 {
		t.Fatalf("skipped directories were counted: %v", stats.ByDir)
	}
}

func TestRawLoggingRulesR4TestFileExemptAndIgnoredDirs(t *testing.T) {
	// A logx _test.go file may import os/fmt (R4 test exemption, R2 test
	// exception), but it still cannot import log/slog (R1 has no test
	// exception outside internal/logx) or third-party loggers (R5).
	violations, _ := scanTree(t, map[string]string{
		"internal/logx/ok_test.go": "package logx\nimport (\"fmt\";\"os\")\nfunc f(){fmt.Println(\"ok\"); _ = os.Stderr}\n",
	})
	if len(violations) != 0 {
		t.Fatalf("logx test file should be R4-exempt, got %s", formatViolations(violations))
	}
	violations, _ = scanTree(t, map[string]string{
		"internal/logx/bad_test.go": "package logx\nimport \"go.uber.org/zap\"\nvar _ = zap.NewNop\n",
	})
	if !hasViolation(violations, "internal/logx/bad_test.go", "R5", "go.uber.org/zap") {
		t.Fatalf("logx test file R5 violation not detected: %s", formatViolations(violations))
	}
	// R1 has no _test.go exception outside internal/logx and internal/redaction.
	violations, _ = scanTree(t, map[string]string{
		"internal/adminapi/bad_test.go": "package adminapi\nimport \"log/slog\"\nvar _ = slog.Default\n",
	})
	if !hasViolation(violations, "internal/adminapi/bad_test.go", "R1", "log/slog") {
		t.Fatalf("non-exception test file R1 violation not detected: %s", formatViolations(violations))
	}
}

func TestRawLoggingRulesViolationIncludesLineAndRelativePath(t *testing.T) {
	violations, _ := scanTree(t, map[string]string{
		"internal/gateway/bad.go": "package gateway\n\nimport \"log/slog\"\n\nvar _ = slog.Default\n",
	})
	if len(violations) == 0 {
		t.Fatal("expected violation")
	}
	v := violations[0]
	if v.File != "internal/gateway/bad.go" {
		t.Errorf("File = %q, want repo-relative slash path", v.File)
	}
	if v.Line != 3 {
		t.Errorf("Line = %d, want 3", v.Line)
	}
	if v.Rule != "R1" {
		t.Errorf("Rule = %q, want R1", v.Rule)
	}
	if !strings.Contains(v.Detail, "log/slog") {
		t.Errorf("Detail = %q, want offending import", v.Detail)
	}
}

func TestRawLoggingRulesInternalLogxForbidsLogOutputCalls(t *testing.T) {
	// R1 allows the log import inside internal/logx (for StdLogger); R2-style
	// check must still forbid log.Print*/Fatal*/Panic* output calls there.
	violations, _ := scanTree(t, map[string]string{
		"internal/logx/bad.go": "package logx\nimport \"log\"\nfunc f(){log.Println(\"raw\")}\n",
	})
	if !hasViolation(violations, "internal/logx/bad.go", "R2", "log.Println") {
		t.Fatalf("expected R2 violation for log.Println in internal/logx non-test; got %s", formatViolations(violations))
	}
	violations, _ = scanTree(t, map[string]string{
		"internal/logx/good.go": "package logx\nimport \"log\"\nvar _ = log.New\nvar _ *log.Logger\n",
	})
	if len(violations) != 0 {
		t.Fatalf("log.New / *log.Logger in internal/logx should be allowed, got %s", formatViolations(violations))
	}
}
