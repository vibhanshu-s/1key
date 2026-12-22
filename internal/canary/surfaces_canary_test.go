package canary

// cross-surface canary harness tests:
// negative controls, unique canary generation, request/error/log/metric/crash
// surface scanning and honest pending-surface marking.

import (
	"bytes"
	"strings"
	"testing"

	"1api.local/core/internal/logx"
	"1api.local/core/internal/redaction"
)

func TestHarnessNegativeControlDetectsInjectedLeak(t *testing.T) {
	c := NewRegistered("negctl")
	if c.Value == "" || c.Kind != KindRegistered {
		t.Fatalf("unexpected canary: %+v", c)
	}
	// Deliberately unsafe/unredacted fake sink: the harness must catch it.
	leaks := ScanText("fake-unsafe-sink", "raw unredacted output: "+c.Value, c)
	if len(leaks) == 0 {
		t.Fatal("harness failed to detect injected canary leak in unsafe fake sink")
	}
	if leaks[0].Surface != "fake-unsafe-sink" || leaks[0].Label != c.Label || leaks[0].Form != "raw" {
		t.Fatalf("unexpected leak report: %+v", leaks[0])
	}
	if strings.Contains(leaks[0].String(), c.Value) {
		t.Fatal("leak report must not echo the canary value")
	}
	if clean := ScanText("safe-surface", "no canary here", c); len(clean) != 0 {
		t.Fatalf("clean text reported leaks: %v", clean)
	}

	outputs := []SurfaceOutput{
		{Surface: "logs", Text: "clean log line"},
		{Surface: "errors", Text: "leaked " + c.Value},
	}
	leaks = ScanOutputs(outputs, c)
	if len(leaks) != 1 || leaks[0].Surface != "errors" {
		t.Fatalf("ScanOutputs leaks = %+v, want one errors leak", leaks)
	}
}

func TestHarnessDetectsEncodedLeakForms(t *testing.T) {
	c := Canary{Label: "encoded", Value: `canary-"q\z-0123456789`, Kind: KindUnregistered}
	forms := c.Forms()
	found := map[string]EncodedForm{}
	for _, f := range forms {
		found[f.Name] = f
	}
	if f, ok := found["raw"]; !ok || f.Value != c.Value {
		t.Fatalf("raw form missing/wrong: %+v", found)
	}
	for _, name := range []string{"json", "base64", "hex", "percent"} {
		if _, ok := found[name]; !ok {
			t.Fatalf("expected encoded form %q in %v", name, namesOf(forms))
		}
	}
	for _, f := range forms {
		if f.Value == "" {
			t.Fatalf("empty encoded form %q", f.Name)
		}
		if f.Name == "raw" {
			continue
		}
		if strings.Contains(f.Value, c.Value) {
			t.Fatalf("encoded form %q unexpectedly contains raw value", f.Name)
		}
		leaks := ScanText("encoded-form", "prefix "+f.Value+" suffix", c)
		if len(leaks) == 0 {
			t.Fatalf("harness did not detect encoded leak form %q", f.Name)
		}
	}
}

func namesOf(forms []EncodedForm) []string {
	out := make([]string, 0, len(forms))
	for _, f := range forms {
		out = append(out, f.Name)
	}
	return out
}

func TestHarnessUniqueGenerationAndPatterns(t *testing.T) {
	seen := map[string]struct{}{}
	for i := 0; i < 100; i++ {
		regC := NewRegistered("gen")
		patC := NewPatterned("genpat")
		unregC := NewUnregistered("genunreg")
		for _, c := range []Canary{regC, patC, unregC} {
			if c.Value == "" {
				t.Fatal("empty generated canary")
			}
			if !strings.Contains(c.Value, "NOT-REAL") {
				t.Fatalf("canary %+v is not obviously marked NOT-REAL", c)
			}
			if _, dup := seen[c.Value]; dup {
				t.Fatalf("duplicate generated canary value %q", c.Value)
			}
			seen[c.Value] = struct{}{}
		}
		if regC.Kind != KindRegistered || strings.HasPrefix(regC.Value, "1API-CANARY-") {
			t.Fatalf("registered canary should not match builtin canary pattern: %+v", regC)
		}
		if patC.Kind != KindPatterned || !strings.HasPrefix(patC.Value, "1API-CANARY-") {
			t.Fatalf("patterned canary = %+v", patC)
		}
		if unregC.Kind != KindUnregistered || strings.HasPrefix(unregC.Value, "1API-CANARY-") {
			t.Fatalf("unregistered canary = %+v", unregC)
		}
	}

	// Register/Unregister helper round-trip.
	reg := redaction.New()
	c := NewRegistered("roundtrip")
	if err := Register(reg, c); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if got := reg.Scrub("x " + c.Value); strings.Contains(got, c.Value) {
		t.Fatalf("registered canary not scrubbed: %q", got)
	}
	if !Unregister(reg, c) {
		t.Fatal("Unregister did not find registered canary")
	}
	if got := reg.Scrub("x " + c.Value); !strings.Contains(got, c.Value) {
		t.Fatalf("canary still scrubbed after Unregister: %q", got)
	}
}

func TestSurfaceMatrixErrorsLogsCrash(t *testing.T) {
	reg := redaction.New()
	regC := NewRegistered("matrix")
	patC := NewPatterned("matrixpat")
	unregC := NewUnregistered("matrixunreg")
	if err := Register(reg, regC); err != nil {
		t.Fatalf("Register: %v", err)
	}
	all := []Canary{regC, patC, unregC}
	var outputs []SurfaceOutput

	// Logs surface: logx JSON-lines with every canary injected into fields.
	var logBuf bytes.Buffer
	l, err := logx.New(&logBuf, logx.Options{Level: logx.LevelDebug, Registry: reg, Now: canaryNow})
	if err != nil {
		t.Fatalf("logx.New: %v", err)
	}
	calls := &callCounters{}
	opaque := opaqueStruct{Exported: unregC.Value, hidden: regC.Value, canary: unregC.Value, calls: calls}
	se := &statefulError{canary: unregC.Value, calls: calls}
	l.Info("request note "+regC.Value+" "+patC.Value,
		logx.String("field", "value "+regC.Value),
		logx.String("password", regC.Value),
		logx.Any("opaque", opaque),
		logx.Err("error", se),
		logx.Any("payload", map[string]any{"password": unregC.Value}),
	)
	if calls.total() != 0 {
		t.Fatalf("opaque/error methods called %d times, want 0", calls.total())
	}
	assertNoLeaks(t, "logs", logBuf.String(), all...)
	if recs := parseCanaryLogLines(t, logBuf.String()); len(recs) != 1 {
		t.Fatalf("log records = %d, want 1", len(recs))
	}
	outputs = append(outputs, SurfaceOutput{Surface: "logs", Text: logBuf.String()})

	// Errors surface: safe helpers and panic recovery text.
	errTexts := []string{
		reg.Sprintf("detail=%s", regC.Value),
		func() string { e := reg.Errorf("E_CODE", "detail=%s", regC.Value); return e.Error() }(),
		reg.SafePanicValue(recoverPanicValue(func() { panic("boom " + regC.Value) })),
		reg.SafePanicValue(se),
		reg.SafePanicValue(opaque),
	}
	for _, txt := range errTexts {
		assertNoLeaks(t, "errors", txt, all...)
		outputs = append(outputs, SurfaceOutput{Surface: "errors", Text: txt})
	}
	if calls.total() != 0 {
		t.Fatalf("error path called opaque/error methods %d times, want 0", calls.total())
	}

	// Crash-artifact surface: recovered panic + scrubbed stack text.
	pv := recoverPanicValue(func() { panic("crash " + regC.Value) })
	artifact := "panic: " + reg.SafePanicValue(pv) + "\n" + reg.Scrub("stack frame value="+regC.Value+" "+patC.Value)
	assertNoLeaks(t, "crash-artifacts", artifact, all...)
	outputs = append(outputs, SurfaceOutput{Surface: "crash-artifacts", Text: artifact})

	// Final cross-surface scan: zero leaks anywhere in captured outputs.
	if leaks := ScanOutputs(outputs, all...); len(leaks) > 0 {
		t.Fatalf("cross-surface canary scan found leaks: %v", leaks)
	}
}

func TestNegativeControlDirectBypassNotClaimedProtected(t *testing.T) {
	// A direct unredacted write is a documented non-guarantee: the harness detects it when given the output, but 1Key does not
	// claim runtime interception of arbitrary non-forbidden writes. Static
	// archtest rules (tested in internal/archtest) reject the raw-logging
	// primitives instead; this is not a runtime sandbox claim.
	c := NewRegistered("bypass")
	fakeBypassOutput := "direct unredacted write: " + c.Value
	leaks := ScanOutputs([]SurfaceOutput{{Surface: "direct-bypass", Text: fakeBypassOutput}}, c)
	if len(leaks) == 0 {
		t.Fatal("negative control: harness must detect direct bypass output as a leak")
	}
}
