package archtest

// raw-logging canary negative controls: synthetic
// forbidden paths carrying a unique canary must fail archtest rules R1-R5.

import (
	"strconv"
	"testing"

	"1api.local/core/internal/canary"
)

func TestT016CanaryRawLoggingBypassFailsArchtest(t *testing.T) {
	c := canary.NewRegistered("archtest")
	q := strconv.Quote(c.Value)

	cases := []struct {
		name   string
		file   string
		src    string
		rule   string
		detail string
	}{
		{
			name:   "log/slog import with canary",
			file:   "internal/gateway/bad_slog.go",
			src:    "package gateway\nimport \"log/slog\"\nfunc f(){ slog.Info(" + q + ") }\n",
			rule:   "R1",
			detail: "log/slog",
		},
		{
			name:   "log import with canary",
			file:   "internal/adminapi/bad_log.go",
			src:    "package adminapi\nimport \"log\"\nfunc f(){ log.Print(" + q + ") }\n",
			rule:   "R1",
			detail: "log",
		},
		{
			name:   "fmt.Fprintf os.Stderr canary",
			file:   "internal/gateway/bad_fprintf.go",
			src:    "package gateway\nimport (\"fmt\";\"os\")\nfunc f(){ fmt.Fprintf(os.Stderr, \"%v\", " + q + ") }\n",
			rule:   "R2",
			detail: "fmt.Fprintf",
		},
		{
			name:   "os.Stderr.Write canary",
			file:   "internal/gateway/bad_stderr.go",
			src:    "package gateway\nimport \"os\"\nfunc f(){ _, _ = os.Stderr.Write([]byte(" + q + ")) }\n",
			rule:   "R2",
			detail: "os.Stderr",
		},
		{
			name:   "builtin println canary",
			file:   "internal/gateway/bad_println.go",
			src:    "package gateway\nfunc f(){ println(" + q + ") }\n",
			rule:   "R2",
			detail: "println",
		},
		{
			name:   "builtin print canary",
			file:   "internal/gateway/bad_print.go",
			src:    "package gateway\nfunc f(){ print(" + q + ") }\n",
			rule:   "R2",
			detail: "print",
		},
		{
			name:   "R2 function value assignment canary",
			file:   "internal/gateway/bad_ref_assign.go",
			src:    "package gateway\nimport \"fmt\"\nfunc f(){ p := fmt.Println; p(" + q + ") }\n",
			rule:   "R2",
			detail: "fmt.Println",
		},
		{
			name:   "R2 aliased fmt canary",
			file:   "internal/gateway/bad_ref_alias.go",
			src:    "package gateway\nimport f \"fmt\"\nfunc f(){ f.Println(" + q + ") }\n",
			rule:   "R2",
			detail: "fmt.Println",
		},
		{
			name:   "R2 passed function value canary",
			file:   "internal/gateway/bad_ref_pass.go",
			src:    "package gateway\nimport \"fmt\"\nfunc use(any){}\nfunc f(){ use(fmt.Printf); _ = " + q + " }\n",
			rule:   "R2",
			detail: "fmt.Printf",
		},
		{
			name:   "R2 var initializer canary",
			file:   "internal/gateway/bad_ref_var.go",
			src:    "package gateway\nimport \"fmt\"\nvar _ = fmt.Fprintln\nvar canary = " + q + "\n",
			rule:   "R2",
			detail: "fmt.Fprintln",
		},
		{
			name:   "R2 struct field initializer canary",
			file:   "internal/gateway/bad_ref_struct.go",
			src:    "package gateway\nimport \"fmt\"\ntype S struct{ h any }\nvar _ = S{h: fmt.Print}\nvar canary = " + q + "\n",
			rule:   "R2",
			detail: "fmt.Print",
		},
		{
			name:   "R5 third-party logger with canary",
			file:   "internal/adminapi/bad_zap.go",
			src:    "package adminapi\nimport \"go.uber.org/zap\"\nfunc f(){ zap.L().Info(" + q + ") }\n",
			rule:   "R5",
			detail: "go.uber.org/zap",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			violations, _ := scanTree(t, map[string]string{tc.file: tc.src})
			if !hasViolation(violations, tc.file, tc.rule, tc.detail) {
				t.Fatalf("canary in forbidden path %s was not rejected by %s (%s); got %s",
					tc.file, tc.rule, tc.detail, formatViolations(violations))
			}
		})
	}
}

func TestT016CanaryArchtestPositiveExceptionsAndLiveScan(t *testing.T) {
	// Documented cmd/ and _test.go exceptions are not flagged, even with a canary.
	c := canary.NewRegistered("archtest-ok")
	q := strconv.Quote(c.Value)
	files := map[string]string{
		"cmd/1api/canary.go":              "package main\nimport (\"fmt\";\"os\")\nfunc f(){ fmt.Fprintln(os.Stderr, " + q + "); println(" + q + ") }\n",
		"internal/gateway/canary_test.go": "package gateway\nimport \"fmt\"\nfunc f(){ fmt.Println(" + q + ") }\n",
	}
	violations, _ := scanTree(t, files)
	if len(violations) != 0 {
		t.Fatalf("documented cmd/test exceptions flagged: %s", formatViolations(violations))
	}

	// Live module scan passes and scans internal/canary (non-vacuous).
	root := moduleRoot(t)
	liveViolations, stats, err := findLoggingViolations(root)
	if err != nil {
		t.Fatalf("findLoggingViolations: %v", err)
	}
	if len(liveViolations) > 0 {
		t.Fatalf("live module raw-logging violations: %s", formatViolations(liveViolations))
	}
	if stats.Total == 0 || stats.ByDir["internal/canary"] == 0 {
		t.Fatalf("live scan non-vacuous check failed: total=%d internal/canary=%d", stats.Total, stats.ByDir["internal/canary"])
	}
}
