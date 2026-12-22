package redaction_test

// External-package test for cross-package embedding of the sealed marker.
// The concrete type's package path is still under 1api.local/core, so the
// package check permits the sealed Redact() call exactly once.

import (
	"sync/atomic"
	"testing"
	"time"

	"1api.local/core/internal/redaction"
)

type externalSealed struct {
	redaction.Sealed
	calls *int32
}

func (e *externalSealed) Redact() string {
	atomic.AddInt32(e.calls, 1)
	return "external-redacted"
}

func TestExternalPackageSealedTypePassesPackageCheck(t *testing.T) {
	var calls int32
	out := redaction.RedactValue(&externalSealed{calls: &calls})
	if out != "external-redacted" {
		t.Fatalf("RedactValue = %q, want external-redacted", out)
	}
	if calls != 1 {
		t.Fatalf("Redact calls = %d, want 1", calls)
	}
	if redaction.RedactValue(time.Time{}) != "0001-01-01T00:00:00Z" {
		t.Fatal("time.Time allowlist regression")
	}
}

func TestPackageLevelSafeHelpers(t *testing.T) {
	const canary = "pkg-canary-NOT-REAL-6161"
	if err := redaction.RegisterSecretString(canary); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = redaction.Default().UnregisterSecretString(canary) })

	if got := redaction.Scrub("x " + canary + " y"); got != "x [REDACTED:SECRET] y" {
		t.Fatalf("package Scrub = %q", got)
	}
	if got := redaction.RedactValue("x " + canary); got != "x [REDACTED:SECRET]" {
		t.Fatalf("package RedactValue = %q", got)
	}
	if got := redaction.SafePanicValue(canary); got != "[REDACTED:SECRET]" {
		t.Fatalf("package SafePanicValue = %q", got)
	}
	if got := redaction.Sprintf("v=%s", canary); got != "v=[REDACTED:SECRET]" {
		t.Fatalf("package Sprintf = %q", got)
	}
	err := redaction.Errorf("PKG_CODE", "v=%s", canary)
	if err == nil || err.Error() != "PKG_CODE: v=[REDACTED:SECRET]" {
		t.Fatalf("package Errorf = %v", err)
	}
	if redaction.RedactValue(nil) != "[REDACTED:nil]" {
		t.Fatal("package RedactValue(nil) regression")
	}
}
