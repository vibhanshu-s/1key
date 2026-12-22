package redaction

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestCorePackagePathPolicy(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"1api.local/core", true},
		{"1api.local/core/internal/redaction", true},
		{"1api.local/core/internal/logx", true},
		{"1api.local/coreevil", false},
		{"example.com/outside/logger", false},
		{"time", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := isCorePackagePath(tc.path); got != tc.want {
			t.Errorf("isCorePackagePath(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestPackagePathOfAndCoreTypeCases(t *testing.T) {
	valuePath := packagePathOf(reflect.TypeOf(countingSealed{}))
	ptrPath := packagePathOf(reflect.TypeOf(&countingSealed{}))
	if valuePath != "1api.local/core/internal/redaction" || ptrPath != valuePath {
		t.Fatalf("packagePathOf in-module value/pointer = %q/%q", valuePath, ptrPath)
	}
	if got := packagePathOf(reflect.TypeOf(time.Time{})); got != "time" {
		t.Fatalf("packagePathOf(time.Time) = %q, want time", got)
	}
	if packagePathOf(nil) != "" {
		t.Fatal("packagePathOf(nil) must be empty")
	}
	if !isCorePackageType(reflect.TypeOf(countingSealed{})) {
		t.Fatal("in-module value type failed isCorePackageType")
	}
	if !isCorePackageType(reflect.TypeOf(&countingSealed{})) {
		t.Fatal("in-module pointer type failed isCorePackageType")
	}
	if isCorePackageType(reflect.TypeOf(time.Time{})) {
		t.Fatal("stdlib time.Time value passed isCorePackageType")
	}
	if isCorePackageType(reflect.TypeOf(&time.Time{})) {
		t.Fatal("stdlib *time.Time passed isCorePackageType")
	}
	if isCorePackageType(reflect.TypeOf(map[string]string{})) {
		t.Fatal("builtin map type passed isCorePackageType")
	}
	if isCorePackageType(nil) {
		t.Fatal("nil type passed isCorePackageType")
	}
}

func TestRedactValueOutsideCorePackagePathRejectsSealedType(t *testing.T) {
	// True negative package-check regression on the real classification path:
	// a value satisfying Redactable (sealed marker + Redact method) whose
	// concrete type path is outside 1api.local/core must yield the placeholder
	// and never call Redact(). Go internal import rules prevent an actual
	// external-module type from importing internal/redaction to embed Sealed,
	// so this injected path seam reproduces the outside-package decision
	// without weakening the production check.
	r := New()
	canary := "outside-package-canary-NOT-REAL-2222"
	var calls int32
	v := &countingSealed{calls: &calls, out: canary}
	out := r.redactValueWithPkgPath(v, func(reflect.Type) string {
		return "example.com/outside/logger"
	})
	mustNotContain(t, out, canary, "outside-package sealed type")
	want := "[REDACTED:*redaction.countingSealed]"
	if out != want {
		t.Fatalf("outside-package sealed type = %q, want %q", out, want)
	}
	if calls != 0 {
		t.Fatalf("outside-package sealed type Redact calls = %d, want 0", calls)
	}
	if !strings.HasPrefix(out, "[REDACTED:") {
		t.Fatalf("outside-package result is not a placeholder: %q", out)
	}
	// Ensure the seam is explicit: production RedactValue still calls an
	// in-module sealed type exactly once.
	var calls2 int32
	inModule := &countingSealed{calls: &calls2, out: "in-module-ok"}
	if got := r.RedactValue(inModule); got != "in-module-ok" || calls2 != 1 {
		t.Fatalf("in-module sealed type = %q calls=%d, want in-module-ok calls=1", got, calls2)
	}
}
