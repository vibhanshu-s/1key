package canary

import (
	"errors"
	"fmt"
	"testing"

	"1api.local/core/internal/redaction"
)

// TestPhase1CrashArtifactRecoveredPanicTextNoCanary exercises the only
// implemented crash-artifact surface (recovered-panic text via
// SafePanicValue + scrubbed stack-like text). A crash-artifact/stack-trace
// writer does not exist yet, so the surface stays PARTIAL; raw runtime stack
// dumps remain a documented non-guarantee.
func TestPhase1CrashArtifactRecoveredPanicTextNoCanary(t *testing.T) {
	reg := redaction.New()
	regC := NewRegistered("phase1crash")
	patC := NewPatterned("phase1crashpat")
	unregC := NewUnregistered("phase1crashunreg")
	if err := Register(reg, regC); err != nil {
		t.Fatalf("Register: %v", err)
	}
	all := []Canary{regC, patC, unregC}

	calls := &callCounters{}
	opaque := opaqueStruct{Exported: unregC.Value, hidden: regC.Value, canary: patC.Value, calls: calls}
	se := &statefulError{canary: regC.Value, calls: calls}
	panicValues := []any{
		"panic " + regC.Value + " " + patC.Value,
		errors.New("error panic " + patC.Value),
		se,
		opaque,
	}
	var outputs []SurfaceOutput
	for i, pv := range panicValues {
		recovered := recoverPanicValue(func() { panic(pv) })
		text := reg.SafePanicValue(recovered) + "\n" + reg.Scrub("stack frame value="+regC.Value+" "+patC.Value)
		if leaks := ScanText("phase1-crash-artifacts", text, all...); len(leaks) > 0 {
			t.Fatalf("crash-artifact text %d leaked canary: %v text=%q", i, leaks, text)
		}
		outputs = append(outputs, SurfaceOutput{Surface: "phase1-crash-artifacts", Text: text})
	}
	if calls.total() != 0 {
		t.Fatalf("opaque/error methods called %d times on crash-artifact paths, want 0", calls.total())
	}
	if leaks := ScanOutputs(outputs, all...); len(leaks) > 0 {
		t.Fatalf("crash-artifact cross-scan found leaks: %v", leaks)
	}

	// Negative control: raw unsafe formatting WOULD leak and the harness must
	// detect it (the crash-artifact writer is not present, so this confirms the
	// non-guarantee is real rather than silently claimed protected).
	unsafeText := fmt.Sprintf("raw panic: %s", regC.Value)
	leaks := ScanText("phase1-crash-artifacts-negative", unsafeText, all...)
	if len(leaks) == 0 {
		t.Fatal("negative control failed: harness did not detect raw crash-artifact leak")
	}
	// Documented non-guarantee negative control: an unregistered secret inside
	// an allowlisted string is not scrubbed by layer 2. The harness detects it;
	// this test proves the non-guarantee is real and not silently claimed safe.
	unregisteredText := reg.SafePanicValue(unregC.Value)
	if leaks := ScanText("phase1-crash-artifacts-unregistered", unregisteredText, all...); len(leaks) == 0 {
		t.Fatal("expected documented non-guarantee: unregistered canary in allowlisted panic string was not detected by harness")
	}
}
