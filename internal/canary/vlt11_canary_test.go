package canary

// VLT-11 canary harness tests: deny-by-default vectors from
// 1API_REDACTION_DENY_DEFAULT_DESIGN.md §8 and the T034
// placeholder-spoof/idempotence vectors where applicable.
//
// All canary values are unique test-only fake strings. No real credentials.

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"1api.local/core/internal/redaction"
)

// assertNoLeaks fails the test if any of the canaries (raw or recognized
// encoded form) appears in text for the named surface.
func assertNoLeaks(t *testing.T, surface, text string, canaries ...Canary) {
	t.Helper()
	if leaks := ScanText(surface, text, canaries...); len(leaks) > 0 {
		t.Fatalf("%s leaked canary: %v", surface, leaks)
	}
}

func expectedPlaceholder(v any) string {
	return "[REDACTED:" + reflect.TypeOf(v).String() + "]"
}

func assertPlaceholder(t *testing.T, label, got string, v any) {
	t.Helper()
	want := expectedPlaceholder(v)
	if got != want {
		t.Fatalf("%s = %q, want %q", label, got, want)
	}
}

// callCounters records whether any forbidden method was invoked.
type callCounters struct {
	String  int32
	Error   int32
	Format  int32
	Unwrap  int32
	Is      int32
	As      int32
	Marshal int32
}

func (c *callCounters) total() int32 {
	return atomic.LoadInt32(&c.String) + atomic.LoadInt32(&c.Error) +
		atomic.LoadInt32(&c.Format) + atomic.LoadInt32(&c.Unwrap) +
		atomic.LoadInt32(&c.Is) + atomic.LoadInt32(&c.As) +
		atomic.LoadInt32(&c.Marshal)
}

// opaqueStruct has a sensitive exported field, an unexported field and a
// String/Error/Format implementation that would return the canary if called.
type opaqueStruct struct {
	Exported string
	hidden   string
	canary   string
	calls    *callCounters
}

func (o opaqueStruct) String() string {
	atomic.AddInt32(&o.calls.String, 1)
	return o.Exported + "|" + o.hidden + "|" + o.canary
}

func (o opaqueStruct) Error() string {
	atomic.AddInt32(&o.calls.Error, 1)
	return o.Exported + "|" + o.hidden + "|" + o.canary
}

func (o opaqueStruct) Format(s fmt.State, verb rune) {
	atomic.AddInt32(&o.calls.Format, 1)
	_ = verb
	_, _ = s.Write([]byte(o.Exported + o.hidden + o.canary))
}

// statefulError has counting/side-effecting Unwrap/Error/Format/String/Is/As/
// MarshalJSON methods and a wrapped canary.
type statefulError struct {
	canary string
	calls  *callCounters
}

func (e *statefulError) Error() string {
	atomic.AddInt32(&e.calls.Error, 1)
	return "stateful-error: " + e.canary
}

func (e *statefulError) Unwrap() error {
	atomic.AddInt32(&e.calls.Unwrap, 1)
	return errors.New(e.canary)
}

func (e *statefulError) Format(s fmt.State, verb rune) {
	atomic.AddInt32(&e.calls.Format, 1)
	_ = verb
	_, _ = s.Write([]byte(e.canary))
}

func (e *statefulError) String() string {
	atomic.AddInt32(&e.calls.String, 1)
	return e.canary
}

func (e *statefulError) Is(target error) bool {
	atomic.AddInt32(&e.calls.Is, 1)
	return false
}

func (e *statefulError) As(target any) bool {
	atomic.AddInt32(&e.calls.As, 1)
	return false
}

func (e *statefulError) MarshalJSON() ([]byte, error) {
	atomic.AddInt32(&e.calls.Marshal, 1)
	return []byte(`"` + e.canary + `"`), nil
}

// countingWrapperError wraps another error with counting Error/Unwrap.
type countingWrapperError struct {
	inner error
	calls *callCounters
	text  string
}

func (w *countingWrapperError) Error() string {
	atomic.AddInt32(&w.calls.Error, 1)
	return w.text
}

func (w *countingWrapperError) Unwrap() error {
	atomic.AddInt32(&w.calls.Unwrap, 1)
	return w.inner
}

// Sealed 1Key types in package 1api.local/core/internal/canary pass the
// concrete-type package check and exercise the guarded Redact() call.
type countingSealed struct {
	redaction.Sealed
	calls *int32
	out   string
}

func (c *countingSealed) Redact() string {
	if c != nil && c.calls != nil {
		atomic.AddInt32(c.calls, 1)
	}
	if c == nil {
		return ""
	}
	return c.out
}

type valueSealed struct {
	redaction.Sealed
	calls *int32
	out   string
}

func (v valueSealed) Redact() string {
	atomic.AddInt32(v.calls, 1)
	return v.out
}

type leakingSealed struct {
	redaction.Sealed
	calls *int32
	out   string
}

func (l leakingSealed) Redact() string {
	atomic.AddInt32(l.calls, 1)
	return l.out
}

type panicSealed struct {
	redaction.Sealed
	calls  *int32
	secret string
}

func (p panicSealed) Redact() string {
	atomic.AddInt32(p.calls, 1)
	panic("redact-panic-secret: " + p.secret)
}

type invalidUTF8Sealed struct{ redaction.Sealed }

func (invalidUTF8Sealed) Redact() string { return "\xff\xfe" }

type oversizeSealed struct{ redaction.Sealed }

func (oversizeSealed) Redact() string { return strings.Repeat("x", redaction.MaxValueBytes+1) }

type unimplementedSealed struct{ redaction.Sealed }

type reentrantSealed struct {
	redaction.Sealed
	reg   *redaction.Registry
	extra string
}

func (r reentrantSealed) Redact() string {
	_ = r.reg.IsSensitiveKey("password")
	_ = r.reg.Scrub("probe")
	_ = r.reg.RegisterSecretString(r.extra)
	return "reentrant-safe"
}

type namedString string

func recoverPanicValue(fn func()) (v any) {
	defer func() { v = recover() }()
	fn()
	return nil
}

func TestPTVLT11OpaqueStructSensitiveField(t *testing.T) {
	reg := redaction.New()
	c := NewRegistered("opaque")
	if err := Register(reg, c); err != nil {
		t.Fatalf("Register: %v", err)
	}
	calls := &callCounters{}
	v := opaqueStruct{Exported: c.Value, hidden: "hidden-" + c.Value, canary: c.Value, calls: calls}

	// Sanity: the methods are wired and would call the counters if invoked.
	_ = fmt.Sprint(v)
	if calls.total() == 0 {
		t.Fatal("test fixture methods are not wired to counters")
	}
	calls.String, calls.Error, calls.Format = 0, 0, 0

	values := []any{v, &v}
	for _, val := range values {
		out := reg.RedactValue(val)
		assertPlaceholder(t, "RedactValue(opaque)", out, val)
		if strings.Contains(out, c.Value) || strings.Contains(out, "hidden-") {
			t.Fatalf("opaque value leaked sensitive field: %q", out)
		}
		rendered := reg.RenderValue(val)
		assertPlaceholder(t, "RenderValue(opaque)", rendered, val)
		assertNoLeaks(t, "errors", out, c)
		assertNoLeaks(t, "errors", rendered, c)
	}
	if calls.total() != 0 {
		t.Fatalf("opaque methods called %d times, want 0", calls.total())
	}
	if got := reg.Sprintf("opaque=%s", v); got != "opaque="+expectedPlaceholder(v) {
		t.Fatalf("Sprintf opaque = %q", got)
	}
	if err := reg.Errorf("OPAQUE", "opaque=%s", v); err == nil || strings.Contains(err.Error(), c.Value) {
		t.Fatalf("Errorf opaque = %v", err)
	}
	if calls.total() != 0 {
		t.Fatalf("opaque methods called %d times after safe helpers, want 0", calls.total())
	}
}

func TestPTVLT11StatefulUnwrapAndWrappedErrors(t *testing.T) {
	reg := redaction.New()
	c := NewRegistered("stateful")
	if err := Register(reg, c); err != nil {
		t.Fatalf("Register: %v", err)
	}
	calls := &callCounters{}
	se := &statefulError{canary: c.Value, calls: calls}

	out := reg.RedactValue(se)
	assertPlaceholder(t, "RedactValue(statefulError)", out, se)
	if strings.Contains(out, c.Value) {
		t.Fatalf("stateful error leaked canary: %q", out)
	}
	assertNoLeaks(t, "errors", out, c)
	if calls.total() != 0 {
		t.Fatalf("stateful error methods called %d times, want 0", calls.total())
	}

	// Custom wrapping error with counting Unwrap/Error.
	var wrapErr error = &countingWrapperError{inner: se, calls: calls, text: "wrap: " + c.Value}
	out = reg.RedactValue(wrapErr)
	assertPlaceholder(t, "RedactValue(wrapper)", out, wrapErr)
	assertNoLeaks(t, "errors", out, c)
	if calls.total() != 0 {
		t.Fatalf("wrapped error methods called %d times, want 0", calls.total())
	}

	// Standard wrapped/joined errors are opaque placeholders.
	wrapped := fmt.Errorf("context: %w", errors.New("raw "+c.Value))
	out = reg.RedactValue(wrapped)
	assertPlaceholder(t, "RedactValue(fmt.wrapError)", out, wrapped)
	assertNoLeaks(t, "errors", out, c)

	joined := errors.Join(errors.New("raw "+c.Value), se)
	before := calls.total()
	out = reg.RedactValue(joined)
	assertPlaceholder(t, "RedactValue(errors.Join)", out, joined)
	assertNoLeaks(t, "errors", out, c)
	if calls.total() != before {
		t.Fatalf("joined error invoked stateful methods")
	}

	if got := reg.SafePanicValue(se); got != expectedPlaceholder(se) {
		t.Fatalf("SafePanicValue(statefulError) = %q", got)
	}
	if calls.total() != 0 {
		t.Fatalf("SafePanicValue called stateful methods")
	}
}

func TestPTVLT11CyclicMapAndSlicePlaceholder(t *testing.T) {
	reg := redaction.New()
	c := NewRegistered("cyclic")
	if err := Register(reg, c); err != nil {
		t.Fatalf("Register: %v", err)
	}
	cyclicMap := map[string]any{}
	cyclicMap["self"] = cyclicMap
	cyclicMap["password"] = c.Value
	cyclicSlider := make([]any, 2)
	cyclicSlider[0] = cyclicSlider
	cyclicSlider[1] = c.Value

	for _, tc := range []struct {
		name string
		v    any
	}{
		{"cyclic map", cyclicMap},
		{"cyclic slice", cyclicSlider},
	} {
		start := time.Now()
		out := reg.RedactValue(tc.v)
		elapsed := time.Since(start)
		if elapsed > 2*time.Second {
			t.Fatalf("%s took %v; cyclic containers must terminate immediately", tc.name, elapsed)
		}
		assertPlaceholder(t, "RedactValue("+tc.name+")", out, tc.v)
		if strings.Contains(out, c.Value) || strings.Contains(out, "password") {
			t.Fatalf("%s leaked content: %q", tc.name, out)
		}
		assertNoLeaks(t, "errors", out, c)
	}
}

func TestPTVLT11MapAnyAnyPasswordKeyAndCollections(t *testing.T) {
	reg := redaction.New()
	c := NewRegistered("mapanys")
	if err := Register(reg, c); err != nil {
		t.Fatalf("Register: %v", err)
	}
	m := map[any]any{"password": c.Value, "token": c.Value, 7: "ok"}
	out := reg.RedactValue(m)
	assertPlaceholder(t, "RedactValue(map[any]any)", out, m)
	if strings.Contains(out, c.Value) || strings.Contains(out, "password") || strings.Contains(out, "token") {
		t.Fatalf("map[any]any leaked key or value: %q", out)
	}
	assertNoLeaks(t, "errors", out, c)

	for _, tc := range []struct {
		name string
		v    any
	}{
		{"map[string]string", map[string]string{"password": c.Value}},
		{"slice", []string{c.Value}},
		{"bytes", []byte(c.Value)},
		{"byte array", [4]byte{1, 2, 3, 4}},
	} {
		got := reg.RedactValue(tc.v)
		assertPlaceholder(t, "RedactValue("+tc.name+")", got, tc.v)
		assertNoLeaks(t, "errors", got, c)
	}
}

func TestPTVLT11PanicValues(t *testing.T) {
	reg := redaction.New()
	c := NewRegistered("panic")
	if err := Register(reg, c); err != nil {
		t.Fatalf("Register: %v", err)
	}

	// Panic string: allowlisted string, scrubbed by layer 2.
	v := recoverPanicValue(func() { panic("boom " + c.Value) })
	out := reg.SafePanicValue(v)
	if out != "boom [REDACTED:SECRET]" {
		t.Fatalf("SafePanicValue(panic string) = %q", out)
	}
	assertNoLeaks(t, "crash-artifacts", out, c)

	// Panic string with invalid UTF-8 fails closed.
	v = recoverPanicValue(func() { panic("\xff\xfe") })
	if got := reg.SafePanicValue(v); got != "[REDACTED:InvalidUTF8]" {
		t.Fatalf("SafePanicValue(invalid UTF-8 string) = %q", got)
	}

	// Panic error/struct/map: placeholders, method counters 0.
	calls := &callCounters{}
	se := &statefulError{canary: c.Value, calls: calls}
	opaque := opaqueStruct{Exported: c.Value, hidden: c.Value, canary: c.Value, calls: calls}
	cyclic := map[string]any{"password": c.Value}
	cyclic["self"] = cyclic
	for _, tc := range []struct {
		name string
		v    any
	}{
		{"error", se},
		{"struct", opaque},
		{"map", cyclic},
	} {
		recovered := recoverPanicValue(func() { panic(tc.v) })
		got := reg.SafePanicValue(recovered)
		assertPlaceholder(t, "SafePanicValue(panic "+tc.name+")", got, tc.v)
		assertNoLeaks(t, "crash-artifacts", got, c)
	}
	if calls.total() != 0 {
		t.Fatalf("panic value methods called %d times, want 0", calls.total())
	}

	// Panicking sealed Redact(): [REDACTED:RedactPanic], no panic value/canary.
	var sealedCalls int32
	ps := panicSealed{calls: &sealedCalls, secret: c.Value}
	got := reg.RedactValue(ps)
	if got != "[REDACTED:RedactPanic]" {
		t.Fatalf("RedactValue(panicSealed) = %q", got)
	}
	if atomic.LoadInt32(&sealedCalls) != 1 {
		t.Fatalf("panicSealed.Redact calls = %d, want 1", sealedCalls)
	}
	assertNoLeaks(t, "crash-artifacts", got, c)
}

func TestPTVLT11SealedRedactPointersAndSentinels(t *testing.T) {
	reg := redaction.New()
	c := NewRegistered("sealed")
	if err := Register(reg, c); err != nil {
		t.Fatalf("Register: %v", err)
	}

	// Non-nil sealed pointer calls Redact() once without dereference issues.
	var calls int32
	p := &countingSealed{calls: &calls, out: "safe-pointer-output"}
	if got := reg.RedactValue(p); got != "safe-pointer-output" {
		t.Fatalf("RedactValue(*countingSealed) = %q", got)
	}
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("countingSealed calls = %d, want 1", calls)
	}

	// Typed-nil sealed pointer: placeholder, Redact() never called.
	var nilSealed *countingSealed
	got := reg.RedactValue(nilSealed)
	assertPlaceholder(t, "RedactValue(typed nil sealed)", got, nilSealed)
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("typed nil sealed called Redact; calls = %d", calls)
	}

	// Value sealed type is allowed and called once.
	var valueCalls int32
	vs := valueSealed{calls: &valueCalls, out: "value-output"}
	if got := reg.RedactValue(vs); got != "value-output" {
		t.Fatalf("RedactValue(valueSealed) = %q", got)
	}
	if atomic.LoadInt32(&valueCalls) != 1 {
		t.Fatalf("valueSealed calls = %d, want 1", valueCalls)
	}

	// Sealed Redact() output containing a registered canary is scrubbed by layer 2.
	var leakCalls int32
	ls := leakingSealed{calls: &leakCalls, out: "leaked " + c.Value}
	got = reg.RedactValue(ls)
	if got != "leaked [REDACTED:SECRET]" {
		t.Fatalf("RedactValue(leakingSealed) = %q", got)
	}
	if atomic.LoadInt32(&leakCalls) != 1 {
		t.Fatalf("leakingSealed calls = %d, want 1", leakCalls)
	}
	assertNoLeaks(t, "errors", got, c)

	// Redact() sentinels.
	if got := reg.RedactValue(invalidUTF8Sealed{}); got != "[REDACTED:RedactInvalid]" {
		t.Fatalf("invalid UTF-8 Redact = %q", got)
	}
	if got := reg.RedactValue(oversizeSealed{}); got != "[REDACTED:RedactOversize]" {
		t.Fatalf("oversize Redact = %q", got)
	}
	if got := reg.RedactValue(unimplementedSealed{}); got != "[REDACTED:Unimplemented]" {
		t.Fatalf("unimplemented Sealed = %q", got)
	}
	if got := reg.RedactValue(nil); got != "[REDACTED:nil]" {
		t.Fatalf("RedactValue(nil) = %q", got)
	}

	// Pointers to allowlisted scalars are never dereferenced.
	s := c.Value
	got = reg.RedactValue(&s)
	if got != "[REDACTED:*string]" {
		t.Fatalf("RedactValue(*string) = %q", got)
	}
	assertNoLeaks(t, "errors", got, c)

	// Named scalar types and uintptr are not allowlisted.
	ns := namedString(c.Value)
	if got := reg.RedactValue(ns); got != "[REDACTED:canary.namedString]" {
		t.Fatalf("RedactValue(namedString) = %q", got)
	}
	if got := reg.RedactValue(uintptr(0x1234)); got != "[REDACTED:uintptr]" {
		t.Fatalf("RedactValue(uintptr) = %q", got)
	}

	// Lock reentrancy/liveness: Redact() touching the registry must not deadlock.
	extra := NewRegistered("reentrant-extra")
	rs := reentrantSealed{reg: reg, extra: extra.Value}
	done := make(chan string, 1)
	go func() { done <- reg.RedactValue(rs) }()
	select {
	case out := <-done:
		if out != "reentrant-safe" {
			t.Fatalf("reentrant Redact = %q", out)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Redact() touching the registry deadlocked")
	}
}

func TestPTVLT11Layer2OverlapMergeAndPatterns(t *testing.T) {
	reg := redaction.New()
	c := NewRegistered("overlap")
	if err := Register(reg, c); err != nil {
		t.Fatalf("Register: %v", err)
	}
	// Pattern overlapping the registered secret: secret precedence wins.
	if err := reg.RegisterPattern("overlap_frag", `vlt11-canary-[A-Za-z0-9-]+`); err != nil {
		t.Fatalf("RegisterPattern overlap: %v", err)
	}
	out := reg.Scrub("prefix " + c.Value + " suffix")
	if out != "prefix [REDACTED:SECRET] suffix" {
		t.Fatalf("overlap Scrub = %q", out)
	}
	assertNoLeaks(t, "errors", out, c)
	if strings.Contains(out, c.Value[:12]) {
		t.Fatalf("overlap Scrub left secret fragment: %q", out)
	}

	// Pattern-only canary (built-in canary_token pattern).
	pc := NewPatterned("pattern")
	pout := reg.Scrub("x " + pc.Value + " y")
	if pout != "x [REDACTED:PATTERN:canary_token] y" {
		t.Fatalf("pattern-only Scrub = %q", pout)
	}
	assertNoLeaks(t, "errors", pout, pc)

	// Registered short secret overlapped by a pattern at prefix/suffix/middle.
	reg2 := redaction.New()
	longSecret := "ovlp-ABC-0123456789-NOT-REAL"
	if err := reg2.RegisterSecretString(longSecret); err != nil {
		t.Fatalf("RegisterSecretString: %v", err)
	}
	for _, expr := range []string{`ovlp-ABC`, `0123456789`, `ABC-0123456789`} {
		name := fmt.Sprintf("ovlp_%d", len(expr))
		if err := reg2.RegisterPattern(name, expr); err != nil {
			t.Fatalf("RegisterPattern(%q): %v", expr, err)
		}
	}
	out = reg2.Scrub("X " + longSecret + " Y")
	if out != "X [REDACTED:SECRET] Y" {
		t.Fatalf("pattern/secret overlap Scrub = %q", out)
	}
	for _, frag := range []string{"ovlp-ABC", "0123456789", "ABC-0123456789"} {
		if strings.Contains(out, frag) {
			t.Fatalf("overlap Scrub left fragment %q in %q", frag, out)
		}
	}

	// Overlapping patterns: deterministic earliest match/registration order.
	reg3 := redaction.New()
	if err := reg3.RegisterPattern("p_first", `zz[0-9]+`); err != nil {
		t.Fatalf("RegisterPattern p_first: %v", err)
	}
	if err := reg3.RegisterPattern("p_second", `zz[0-9]+`); err != nil {
		t.Fatalf("RegisterPattern p_second: %v", err)
	}
	if got := reg3.Scrub("a zz123 b"); got != "a [REDACTED:PATTERN:p_first] b" {
		t.Fatalf("overlapping pattern Scrub = %q", got)
	}

	// Pattern edge validation: empty-matching/zero-width rejected, errors do not echo.
	for _, expr := range []string{"", "a*", "^", "$", "(?m)^", `\b`, "(?:" + c.Value + ")*"} {
		err := reg.RegisterPattern("bad", expr)
		if err == nil {
			t.Fatalf("RegisterPattern(%q) accepted empty/zero-width pattern", expr)
		}
		if strings.Contains(err.Error(), c.Value) {
			t.Fatalf("RegisterPattern error echoed secret/pattern: %v", err)
		}
	}
	// Secret substring of a reserved token rejected without echoing.
	for _, sec := range []string{"SECRET", "EDACTED", "SensitiveKey"} {
		err := reg.RegisterSecretString(sec)
		if err == nil {
			t.Fatalf("RegisterSecretString(%q) accepted reserved-token substring", sec)
		}
		if strings.Contains(err.Error(), sec) {
			t.Fatalf("RegisterSecretString error echoed secret: %v", err)
		}
	}
}

func TestPTVLT11UTF8OversizeAndSafeHelpers(t *testing.T) {
	reg := redaction.New()
	c := NewRegistered("helpers")
	if err := Register(reg, c); err != nil {
		t.Fatalf("Register: %v", err)
	}

	if got := reg.RedactValue("\xff\xfe" + c.Value); got != "[REDACTED:InvalidUTF8]" {
		t.Fatalf("invalid UTF-8 string = %q", got)
	}
	if got := reg.Scrub("\xff" + c.Value); got != "[REDACTED:InvalidUTF8]" {
		t.Fatalf("Scrub invalid UTF-8 = %q", got)
	}
	big := strings.Repeat("a", redaction.MaxValueBytes+1) + c.Value
	if got := reg.RedactValue(big); got != "[REDACTED:Oversize]" {
		t.Fatalf("oversize value = %q", got)
	}
	if got := reg.Scrub(strings.Repeat("b", redaction.MaxEmitBytes+1) + c.Value); got != "[REDACTED:Oversize]" {
		t.Fatalf("Scrub oversize = %q", got)
	}

	// Sprintf/Errorf: only %% and %s; never emit Go %! diagnostics or raw args.
	if got := reg.Sprintf("%v", c.Value); got != "[REDACTED:FormatError]" {
		t.Fatalf("Sprintf unknown verb = %q", got)
	}
	if got := reg.Sprintf("%s %s", c.Value); got != "[REDACTED:FormatError]" {
		t.Fatalf("Sprintf arg mismatch = %q", got)
	}
	if got := reg.Sprintf("%s", c.Value, "extra"); got != "[REDACTED:FormatError]" {
		t.Fatalf("Sprintf extra arg = %q", got)
	}
	if got := reg.Sprintf("x=%s", c.Value); got != "x=[REDACTED:SECRET]" {
		t.Fatalf("Sprintf registered arg = %q", got)
	}
	assertNoLeaks(t, "errors", reg.Sprintf("%v", c.Value), c)

	err := reg.Errorf("HELP_1", "v=%s", c.Value)
	if err == nil || err.Error() != "HELP_1: v=[REDACTED:SECRET]" {
		t.Fatalf("Errorf = %v", err)
	}
	assertNoLeaks(t, "errors", err.Error(), c)

	// NewSafeError uses the default registry.
	defaultC := NewRegistered("safeerr")
	if err := Register(nil, defaultC); err != nil {
		t.Fatalf("Register default: %v", err)
	}
	t.Cleanup(func() { Unregister(nil, defaultC) })
	se := redaction.NewSafeError("SAFE_ERR", "detail "+defaultC.Value)
	if se == nil || se.Error() != "SAFE_ERR: detail [REDACTED:SECRET]" {
		t.Fatalf("NewSafeError = %v", se)
	}
	assertNoLeaks(t, "errors", se.Redact(), defaultC)
	if _, hasUnwrap := any(se).(interface{ Unwrap() error }); hasUnwrap {
		t.Fatal("SafeError must not implement Unwrap")
	}
	if got := redaction.NewSafeError("bad code!", "detail").Error(); got != "ERROR: [REDACTED:FormatError]" {
		t.Fatalf("NewSafeError invalid code = %q", got)
	}
	if got := redaction.NewSafeError("CODE", "\xff").Error(); got != "CODE: [REDACTED:InvalidUTF8]" {
		t.Fatalf("NewSafeError invalid UTF-8 = %q", got)
	}
	if got := redaction.NewSafeError("CODE", strings.Repeat("z", redaction.MaxValueBytes+1)).Error(); got != "CODE: [REDACTED:Oversize]" {
		t.Fatalf("NewSafeError oversize = %q", got)
	}
}

func TestPTVLT11PlaceholderSpoofAndIdempotence(t *testing.T) {
	reg := redaction.New()
	c := NewRegistered("spoof")
	if err := Register(reg, c); err != nil {
		t.Fatalf("Register: %v", err)
	}
	vectors := []string{
		"[REDACTED:x] " + c.Value,
		"[REDACTED:" + c.Value + "]",
		"[REDACTED:x " + c.Value + " y]",
		"[REDACTED:outer [REDACTED:inner " + c.Value + "]]",
		"[REDACTED:unclosed " + c.Value,
		`{"password":"` + c.Value + `"}`,
		`"[REDACTED:x] {\"api_key\":\"` + c.Value + `\"}"`,
		"[[REDACTED:[[REDACTED:" + c.Value + "]]]]",
		"[REDACTED",
		"[REDACTED:",
	}
	for _, vector := range vectors {
		out := reg.Scrub(vector)
		if strings.Contains(out, c.Value) {
			t.Fatalf("spoof vector leaked canary; input=%q out=%q", vector, out)
		}
		assertNoLeaks(t, "errors", out, c)
		again := reg.Scrub(out)
		if again != out {
			t.Fatalf("Scrub not idempotent: first=%q second=%q", out, again)
		}
		// RedactValue on an allowlisted string is Scrub(value).
		if got := reg.RedactValue(vector); reg.Scrub(got) != got {
			t.Fatalf("RedactValue result not scrub-idempotent: %q", got)
		}
	}

	// JSON-line scrub: no marker trust, JSON remains valid (or fixed sentinel),
	// and the operation is idempotent.
	line := `{"time":"2026-12-16T00:00:00Z","level":"info","msg":"[REDACTED:x] ` + c.Value + `","attrs":{"note":"[REDACTED:` + c.Value + `]"}}`
	out := reg.ScrubJSONLine(line)
	if strings.Contains(out, c.Value) {
		t.Fatalf("ScrubJSONLine leaked canary: %q", out)
	}
	if again := reg.ScrubJSONLine(out); again != out {
		t.Fatalf("ScrubJSONLine not idempotent: first=%q second=%q", out, again)
	}
	assertNoLeaks(t, "logs", out, c)

	// password:xy idempotence vector with a short raw-only secret.
	reg2 := redaction.New()
	if err := reg2.RegisterSecretString("xy"); err != nil {
		t.Fatalf("RegisterSecretString(xy): %v", err)
	}
	first := reg2.Scrub("password:xy")
	if first != "password:[REDACTED:SECRET]" {
		t.Fatalf("Scrub(password:xy) = %q", first)
	}
	if second := reg2.Scrub(first); second != first {
		t.Fatalf("Scrub not idempotent for password:xy: %q vs %q", first, second)
	}
	// Custom patterns matching reserved tokens are rejected at registration.
	for _, expr := range []string{"REDACTED", ".+", `\[REDACTED.*`} {
		if err := reg2.RegisterPattern("bad", expr); err == nil {
			t.Fatalf("RegisterPattern(%q) accepted token-matching pattern", expr)
		}
	}
}

func TestPTVLT11JSONSyntaxAndEncodedSecretVectors(t *testing.T) {
	c := NewRegistered("json")
	// Secrets containing JSON syntax/escapes from §13.5.
	t.Run("boundary-syntax-secrets", func(t *testing.T) {
		secrets := []string{
			`","level":"info` + c.Value,
			`hello","attrs":{` + c.Value,
			`note":"VALUE` + c.Value,
			`VALUE"}}` + c.Value,
		}
		for i, secret := range secrets {
			reg := redaction.New()
			if err := reg.RegisterSecretString(secret); err != nil {
				t.Fatalf("RegisterSecretString(%d): %v", i, err)
			}
			lineBytes, err := json.Marshal(map[string]any{
				"time":  "2026-12-16T00:00:00Z",
				"level": "info",
				"msg":   "hello",
				"attrs": map[string]string{"note": "VALUE" + secret},
			})
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			line := string(lineBytes)
			out := reg.ScrubJSONLine(line)
			sc := Canary{Label: "json-secret", Value: secret, Kind: KindRegistered}
			if leaks := ScanText("logs", out, sc); len(leaks) > 0 {
				t.Fatalf("vector %d: ScrubJSONLine leaked secret: %v (out=%q)", i, leaks, out)
			}
			if again := reg.ScrubJSONLine(out); again != out {
				t.Fatalf("vector %d: ScrubJSONLine not idempotent", i)
			}
		}
	})

	t.Run("json-escaped-secret", func(t *testing.T) {
		const secret = `a\"b` // literal backslash + quote as registered
		reg := redaction.New()
		if err := reg.RegisterSecretString(secret); err != nil {
			t.Fatalf("RegisterSecretString: %v", err)
		}
		line := `{"time":"2026-12-16T00:00:00Z","level":"info","msg":"a\"b","attrs":{}}`
		out := reg.ScrubJSONLine(line)
		sc := Canary{Label: "json-escaped", Value: secret, Kind: KindRegistered}
		if leaks := ScanText("logs", out, sc); len(leaks) > 0 {
			t.Fatalf("ScrubJSONLine leaked JSON-escaped secret: %v (out=%q)", leaks, out)
		}
		if again := reg.ScrubJSONLine(out); again != out {
			t.Fatalf("ScrubJSONLine not idempotent: %q vs %q", out, again)
		}
	})

	t.Run("encoded-forms-scrubbed", func(t *testing.T) {
		reg := redaction.New()
		ec := NewRegistered("encoded")
		if err := Register(reg, ec); err != nil {
			t.Fatalf("Register: %v", err)
		}
		for _, form := range ec.Forms() {
			if form.Name == "raw" {
				continue
			}
			out := reg.Scrub("value=" + form.Value + " end")
			if leaks := ScanText("errors", out, ec); len(leaks) > 0 {
				t.Fatalf("encoded form %q leaked: %v (out=%q)", form.Name, leaks, out)
			}
		}
	})
}

func TestPTVLT11LivenessAndConcurrency(t *testing.T) {
	// Newline-leading registered secret must terminate (no livelock).
	reg := redaction.New()
	nl := NewRegistered("newline")
	secret := "\n" + nl.Value
	if err := reg.RegisterSecretString(secret); err != nil {
		t.Fatalf("RegisterSecretString: %v", err)
	}
	done := make(chan string, 1)
	go func() { done <- reg.Scrub("lead " + secret + " tail") }()
	select {
	case out := <-done:
		assertNoLeaks(t, "errors", out, nl)
	case <-time.After(2 * time.Second):
		t.Fatal("Scrub livelocked on newline-leading registered secret")
	}

	// Concurrent registration + scrubbing under a local registry.
	reg2 := redaction.New()
	master := NewRegistered("concurrent")
	if err := Register(reg2, master); err != nil {
		t.Fatalf("Register: %v", err)
	}
	const workers = 8
	leaks := make(chan string, workers)
	doneConc := make(chan struct{})
	go func() {
		defer close(doneConc)
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				extra := NewRegistered(fmt.Sprintf("worker%d", i))
				for j := 0; j < 20; j++ {
					_ = reg2.RegisterSecretString(extra.Value)
					out := reg2.Scrub("x " + master.Value + " " + extra.Value)
					if len(ScanText("errors", out, master, extra)) > 0 {
						select {
						case leaks <- "concurrent scrub leaked canary":
						default:
						}
					}
					_ = reg2.UnregisterSecretString(extra.Value)
				}
			}(i)
		}
		wg.Wait()
	}()
	select {
	case <-doneConc:
	case <-time.After(5 * time.Second):
		t.Fatal("concurrent registration/scrubbing did not complete (possible deadlock)")
	}
	select {
	case msg := <-leaks:
		t.Fatal(msg)
	default:
	}
}
