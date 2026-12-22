package redaction

// Tests for the deny-by-default redaction contract and the minimal
// API delta. Fixtures are fake, clearly non-production
// values; failure messages never print fixture secret values.

import (
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

func mustNotContain(t *testing.T, out, hidden, label string) {
	t.Helper()
	if hidden != "" && strings.Contains(out, hidden) {
		t.Fatalf("%s: output leaked a hidden value (len=%d)", label, len(hidden))
	}
}

func wants(t *testing.T, got, want, label string) {
	t.Helper()
	if got != want {
		t.Fatalf("%s = %q, want %q", label, got, want)
	}
}

type countingSealed struct {
	Sealed
	calls *int32
	out   string
}

func (c *countingSealed) Redact() string {
	atomic.AddInt32(c.calls, 1)
	return c.out
}

type valueSealed struct {
	Sealed
	calls *int32
}

func (v valueSealed) Redact() string {
	atomic.AddInt32(v.calls, 1)
	return "value-redacted"
}

type panicSealed struct{ Sealed }

func (panicSealed) Redact() string { panic("canary-panic-value-NOT-REAL") }

type invalidSealed struct{ Sealed }

func (invalidSealed) Redact() string { return "\xff\xfe" }

type oversizeSealed struct{ Sealed }

func (oversizeSealed) Redact() string { return strings.Repeat("a", MaxValueBytes+1) }

type unredactedSealed struct{ Sealed }

type reentrantSealed struct {
	Sealed
	reg *Registry
}

func (r reentrantSealed) Redact() string {
	// Must not deadlock: no registry lock may be held while Redact runs.
	_ = r.reg.RegisterSecretString("inside-redact-NOT-REAL-77")
	return "reentrant"
}

type countingOpaque struct {
	canary           string
	StringCalls      *int32
	GoStringCalls    *int32
	ErrorCalls       *int32
	FormatCalls      *int32
	UnwrapCalls      *int32
	MarshalJSONCalls *int32
	MarshalTextCalls *int32
	LogValueCalls    *int32
}

func (c *countingOpaque) String() string {
	atomic.AddInt32(c.StringCalls, 1)
	return c.canary
}

func (c *countingOpaque) GoString() string {
	atomic.AddInt32(c.GoStringCalls, 1)
	return c.canary
}

func (c *countingOpaque) Error() string {
	atomic.AddInt32(c.ErrorCalls, 1)
	return c.canary
}

func (c *countingOpaque) Format(f fmt.State, verb rune) {
	atomic.AddInt32(c.FormatCalls, 1)
	_, _ = io.WriteString(f, c.canary)
}

func (c *countingOpaque) Unwrap() error {
	atomic.AddInt32(c.UnwrapCalls, 1)
	return errors.New(c.canary)
}

func (c *countingOpaque) MarshalJSON() ([]byte, error) {
	atomic.AddInt32(c.MarshalJSONCalls, 1)
	return []byte(c.canary), nil
}

func (c *countingOpaque) MarshalText() ([]byte, error) {
	atomic.AddInt32(c.MarshalTextCalls, 1)
	return []byte(c.canary), nil
}

func (c *countingOpaque) LogValue() any {
	atomic.AddInt32(c.LogValueCalls, 1)
	return c.canary
}

type statefulError struct {
	canary      string
	ErrorCalls  *int32
	UnwrapCalls *int32
	FormatCalls *int32
}

func (e *statefulError) Error() string {
	atomic.AddInt32(e.ErrorCalls, 1)
	return e.canary
}

func (e *statefulError) Unwrap() error {
	atomic.AddInt32(e.UnwrapCalls, 1)
	return errors.New(e.canary)
}

func (e *statefulError) Format(f fmt.State, verb rune) {
	atomic.AddInt32(e.FormatCalls, 1)
	_, _ = io.WriteString(f, e.canary)
}

type namedString string
type namedInt int
type namedUintptr uintptr

func TestRedactValueAllowlistAndPlaceholders(t *testing.T) {
	r := New()
	canary := "canary-value-NOT-REAL-9911"

	cases := []struct {
		name string
		in   any
		want string
	}{
		{"untyped nil", nil, "[REDACTED:nil]"},
		{"string", "hello", "hello"},
		{"bool true", true, "true"},
		{"bool false", false, "false"},
		{"int", int(-42), "-42"},
		{"int8", int8(-8), "-8"},
		{"int16", int16(-16), "-16"},
		{"int32", int32(-32), "-32"},
		{"int64", int64(-64), "-64"},
		{"uint", uint(42), "42"},
		{"uint8", uint8(8), "8"},
		{"uint16", uint16(16), "16"},
		{"uint32", uint32(32), "32"},
		{"uint64", uint64(64), "64"},
		{"float32", float32(1.5), "1.5"},
		{"float64", float64(2.25), "2.25"},
		{"float64 NaN", math.NaN(), "NaN"},
		{"float64 +Inf", math.Inf(1), "+Inf"},
		{"float64 -Inf", math.Inf(-1), "-Inf"},
		{"time.Time", time.Date(2026, 12, 16, 12, 0, 0, 123, time.FixedZone("x", 3600)), "2026-12-16T11:00:00.000000123Z"},
		{"time.Duration", 1500 * time.Millisecond, "1.5s"},
		{"named string", namedString(canary), "[REDACTED:redaction.namedString]"},
		{"named int", namedInt(7), "[REDACTED:redaction.namedInt]"},
		{"uintptr", uintptr(0xdeadbeef), "[REDACTED:uintptr]"},
		{"named uintptr", namedUintptr(1), "[REDACTED:redaction.namedUintptr]"},
		{"[]byte", []byte(canary), "[REDACTED:[]uint8]"},
		{"byte array", [4]byte{1, 2, 3, 4}, "[REDACTED:[4]uint8]"},
		{"struct", struct{ A string }{A: canary}, "[REDACTED:struct { A string }]"},
		{"slice", []string{canary}, "[REDACTED:[]string]"},
		{"map", map[string]string{"k": canary}, "[REDACTED:map[string]string]"},
		{"chan", make(chan int), "[REDACTED:chan int]"},
		{"func", func() {}, "[REDACTED:func()]"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := r.RedactValue(tc.in)
			mustNotContain(t, out, canary, tc.name)
			wants(t, out, tc.want, tc.name)
		})
	}
}

func TestRedactValueInvalidUTF8AndOversizeString(t *testing.T) {
	r := New()
	out := r.RedactValue(string([]byte{0xff, 0xfe, 'a'}))
	if !utf8.ValidString(out) {
		t.Fatalf("invalid UTF-8 output is not valid UTF-8")
	}
	wants(t, out, "[REDACTED:InvalidUTF8]", "invalid UTF-8 string")

	oversize := strings.Repeat("z", MaxValueBytes+1)
	wants(t, r.RedactValue(oversize), "[REDACTED:Oversize]", "oversize string")
	wants(t, r.RedactValue(strings.Repeat("z", MaxValueBytes)), strings.Repeat("z", MaxValueBytes), "max-size string")
}

func TestRedactValueOpaqueStructNeverCallsMethods(t *testing.T) {
	r := New()
	canary := "opaque-secret-NOT-REAL-12345"
	var s, gs, e, f, u, mj, mt, lv int32
	opaque := &countingOpaque{
		canary: canary, StringCalls: &s, GoStringCalls: &gs, ErrorCalls: &e, FormatCalls: &f,
		UnwrapCalls: &u, MarshalJSONCalls: &mj, MarshalTextCalls: &mt, LogValueCalls: &lv,
	}
	out := r.RedactValue(opaque)
	mustNotContain(t, out, canary, "opaque struct")
	wants(t, out, "[REDACTED:*redaction.countingOpaque]", "opaque struct placeholder")
	for name, n := range map[string]int32{
		"String": s, "GoString": gs, "Error": e, "Format": f, "Unwrap": u,
		"MarshalJSON": mj, "MarshalText": mt, "LogValue": lv,
	} {
		if n != 0 {
			t.Errorf("%s called %d times, want 0", name, n)
		}
	}
	// Value (non-pointer) form also never calls methods.
	var s2, gs2, e2, f2, u2, mj2, mt2, lv2 int32
	val := countingOpaque{
		canary: canary, StringCalls: &s2, GoStringCalls: &gs2, ErrorCalls: &e2, FormatCalls: &f2,
		UnwrapCalls: &u2, MarshalJSONCalls: &mj2, MarshalTextCalls: &mt2, LogValueCalls: &lv2,
	}
	out = r.RedactValue(val)
	mustNotContain(t, out, canary, "opaque struct value")
	wants(t, out, "[REDACTED:redaction.countingOpaque]", "opaque struct value placeholder")
	if s2+gs2+e2+f2+u2+mj2+mt2+lv2 != 0 {
		t.Fatal("methods were called on an opaque struct value")
	}
}

func TestRedactValueErrorsAreOpaque(t *testing.T) {
	r := New()
	canary := "error-secret-NOT-REAL-31337"

	var ec, uc, fc int32
	se := &statefulError{canary: canary, ErrorCalls: &ec, UnwrapCalls: &uc, FormatCalls: &fc}
	out := r.RedactValue(se)
	mustNotContain(t, out, canary, "stateful error")
	wants(t, out, "[REDACTED:*redaction.statefulError]", "stateful error placeholder")
	if ec != 0 || uc != 0 || fc != 0 {
		t.Fatalf("error methods called: Error=%d Unwrap=%d Format=%d", ec, uc, fc)
	}

	base := errors.New(canary)
	wrapped := fmt.Errorf("wrap: %w", base)
	joined := errors.Join(errors.New(canary), wrapped)
	for name, err := range map[string]error{"base": base, "wrapped": wrapped, "joined": joined} {
		out := r.RedactValue(err)
		mustNotContain(t, out, canary, name)
		if !strings.HasPrefix(out, "[REDACTED:") {
			t.Errorf("%s: error rendered as %q, want placeholder", name, out)
		}
	}
}

func TestRedactValueCyclicContainersAndMapsTerminate(t *testing.T) {
	r := New()
	canary := "cyclic-secret-NOT-REAL-424242"
	m := map[string]any{}
	m["self"] = m
	m["password"] = canary
	out := r.RedactValue(m)
	mustNotContain(t, out, canary, "cyclic map")
	wants(t, out, "[REDACTED:map[string]interface {}]", "cyclic map placeholder")

	s := make([]any, 1)
	s[0] = s
	out = r.RedactValue(s)
	wants(t, out, "[REDACTED:[]interface {}]", "cyclic slice placeholder")

	anyMap := map[any]any{"password": canary}
	out = r.RedactValue(anyMap)
	mustNotContain(t, out, canary, "map[any]any")
	mustNotContain(t, out, "password", "map[any]any key")
	if !strings.HasPrefix(out, "[REDACTED:map[") {
		t.Fatalf("map[any]any placeholder = %q", out)
	}
}

func TestRedactValuePointersNeverDereferenced(t *testing.T) {
	r := New()
	canary := "pointer-secret-NOT-REAL-5555"
	s := canary
	out := r.RedactValue(&s)
	mustNotContain(t, out, canary, "pointer to string")
	wants(t, out, "[REDACTED:*string]", "pointer to string placeholder")

	opaque := &countingOpaque{canary: canary}
	out = r.RedactValue(opaque)
	mustNotContain(t, out, canary, "pointer to struct")
	wants(t, out, "[REDACTED:*redaction.countingOpaque]", "pointer to struct placeholder")

	// Typed nils are placeholders and never call Redact() (calling Redact on a
	// nil receiver would panic and yield RedactPanic instead).
	var nilSealed *countingSealed
	out = r.RedactValue(nilSealed)
	wants(t, out, "[REDACTED:*redaction.countingSealed]", "typed nil sealed pointer")
	// Interface holding typed nil is not untyped nil.
	var iface any = nilSealed
	wants(t, r.RedactValue(iface), "[REDACTED:*redaction.countingSealed]", "typed nil in interface")
}

func TestRedactValueSealedTypes(t *testing.T) {
	r := New()
	canary := "sealed-secret-NOT-REAL-777"

	var calls int32
	ptr := &countingSealed{calls: &calls, out: "safe-output " + canary}
	// Register the canary so layer 2 scrubs it from sealed output.
	if err := r.RegisterSecretString(canary); err != nil {
		t.Fatal(err)
	}
	out := r.RedactValue(ptr)
	if calls != 1 {
		t.Fatalf("non-nil sealed pointer Redact calls = %d, want 1", calls)
	}
	mustNotContain(t, out, canary, "sealed Redact output layer-2 scrub")
	wants(t, out, "safe-output [REDACTED:SECRET]", "sealed pointer output")

	var vcalls int32
	out = r.RedactValue(valueSealed{calls: &vcalls})
	if vcalls != 1 {
		t.Fatalf("sealed value Redact calls = %d, want 1", vcalls)
	}
	wants(t, out, "value-redacted", "sealed value output")

	// Fail-closed sentinels.
	wants(t, r.RedactValue(panicSealed{}), "[REDACTED:RedactPanic]", "panicking Redact")
	wants(t, r.RedactValue(invalidSealed{}), "[REDACTED:RedactInvalid]", "invalid UTF-8 Redact")
	wants(t, r.RedactValue(oversizeSealed{}), "[REDACTED:RedactOversize]", "oversize Redact")
	wants(t, r.RedactValue(unredactedSealed{}), "[REDACTED:Unimplemented]", "unimplemented sealed default")
}

func TestRedactValueSealedLockReentrancyAndNoLockDuringCall(t *testing.T) {
	r := New()
	done := make(chan string, 1)
	go func() {
		done <- r.RedactValue(reentrantSealed{reg: r})
	}()
	select {
	case out := <-done:
		wants(t, out, "reentrant", "reentrant Redact output")
	case <-time.After(2 * time.Second):
		t.Fatal("Redact deadlocked while registering a secret (registry lock held during Redact)")
	}
	if r.SecretCount() != 1 {
		t.Fatalf("secret registered from Redact not retained; count=%d", r.SecretCount())
	}
}

func TestRedactValueScrubsAllowlistedStringsAndSanitizesTypePlaceholders(t *testing.T) {
	r := New()
	canary := "registered-canary-NOT-REAL-909090"
	if err := r.RegisterSecretString(canary); err != nil {
		t.Fatal(err)
	}
	out := r.RedactValue("before " + canary + " after")
	mustNotContain(t, out, canary, "allowlisted string")
	wants(t, out, "before [REDACTED:SECRET] after", "allowlisted string scrub")

	// Sanitizer unit checks.
	long := strings.Repeat("a", 300)
	got := sanitizeTypeString(long)
	if len(got) > 128 || len(got) == 0 {
		t.Fatalf("sanitizeTypeString(long) len=%d, want 1..128", len(got))
	}
	wants(t, sanitizeTypeString(""), "unknown", "empty type sanitize")
	wants(t, sanitizeTypeString("a\x01b\xffc"), "a?b?c", "control/non-ASCII type sanitize")
	wants(t, sanitizeTypeString("Ünïcode"), "?n?code", "unicode type sanitize")
}

func TestSafeErrorContract(t *testing.T) {
	r := New()
	canary := "safeerr-canary-NOT-REAL-1212"
	if err := r.RegisterSecretString(canary); err != nil {
		t.Fatal(err)
	}

	err := r.Errorf("CONFIG_INVALID", "bad value %s in %s", canary, "config")
	mustNotContain(t, err.Error(), canary, "Errorf message")
	if !strings.HasPrefix(err.Error(), "CONFIG_INVALID: ") {
		t.Fatalf("Errorf error text = %q", err.Error())
	}
	if strings.Contains(err.Error(), "%!") {
		t.Fatalf("Errorf produced fmt diagnostic text")
	}
	se, ok := err.(*SafeError)
	if !ok {
		t.Fatalf("Errorf returned %T, want *SafeError", err)
	}
	wants(t, se.Redact(), se.Error(), "SafeError Redact vs Error")
	wants(t, r.RedactValue(se), se.Error(), "RedactValue(SafeError)")
	if _, ok := any(se).(interface{ Unwrap() error }); ok {
		t.Fatal("SafeError must not implement Unwrap")
	}
	if _, ok := any(se).(interface{ Is(error) bool }); ok {
		t.Fatal("SafeError must not implement Is")
	}
	if _, ok := any(se).(interface{ As(any) bool }); ok {
		t.Fatal("SafeError must not implement As")
	}

	// Invalid code -> fixed ERROR code and FormatError message.
	bad := NewSafeError("bad code!", "some message")
	wants(t, bad.Redact(), "ERROR: [REDACTED:FormatError]", "invalid code SafeError")

	// Empty message.
	empty := NewSafeError("CODE_OK", "")
	wants(t, empty.Redact(), "CODE_OK", "empty message SafeError")

	// Invalid UTF-8 and oversize messages fail closed.
	invalid := NewSafeError("CODE_OK", string([]byte{0xff}))
	wants(t, invalid.Redact(), "CODE_OK: [REDACTED:InvalidUTF8]", "invalid UTF-8 SafeError message")
	oversize := NewSafeError("CODE_OK", strings.Repeat("a", MaxValueBytes+1))
	wants(t, oversize.Redact(), "CODE_OK: [REDACTED:Oversize]", "oversize SafeError message")

	// Message is scrubbed via the default registry.
	if err := Default().RegisterSecretString(canary); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = Default().UnregisterSecretString(canary) })
	scrubbed := NewSafeError("CODE_OK", "value "+canary)
	mustNotContain(t, scrubbed.Redact(), canary, "NewSafeError scrub")
}

func TestSprintfOnlyPercentSAndPercentPercent(t *testing.T) {
	r := New()
	canary := "sprintf-canary-NOT-REAL-3434"
	if err := r.RegisterSecretString(canary); err != nil {
		t.Fatal(err)
	}
	wants(t, r.Sprintf("plain"), "plain", "Sprintf plain")
	wants(t, r.Sprintf("100%% %s %s", "ok", canary), "100% ok [REDACTED:SECRET]", "Sprintf %s and %%")
	wants(t, r.Sprintf("%s", 42), "42", "Sprintf allowlisted int")
	wants(t, r.Sprintf("%s", struct{ A string }{A: canary}), "[REDACTED:struct { A string }]", "Sprintf opaque struct")
	wants(t, r.Sprintf("%d", 42), "[REDACTED:FormatError]", "Sprintf unknown verb")
	wants(t, r.Sprintf("%s"), "[REDACTED:FormatError]", "Sprintf missing arg")
	wants(t, r.Sprintf("no verbs", 1), "[REDACTED:FormatError]", "Sprintf extra arg")
	wants(t, r.Sprintf("trailing %"), "[REDACTED:FormatError]", "Sprintf trailing percent")
	wants(t, r.Sprintf("%s", errWrapper{msg: canary}), "[REDACTED:redaction.errWrapper]", "Sprintf opaque error")
	if out := r.Sprintf("%s", canary); strings.Contains(out, "%!") {
		t.Fatal("Sprintf emitted Go fmt diagnostic")
	}
}

type errWrapper struct{ msg string }

func (e errWrapper) Error() string { return e.msg }

func TestSafePanicValueEqualsRedactValue(t *testing.T) {
	r := New()
	canary := "panic-canary-NOT-REAL-5656"
	if err := r.RegisterSecretString(canary); err != nil {
		t.Fatal(err)
	}
	wants(t, r.SafePanicValue("boom "+canary), "boom [REDACTED:SECRET]", "panic string scrubbed")
	wants(t, r.SafePanicValue(errors.New(canary)), r.RedactValue(errors.New(canary)), "panic error opaque")
	mustNotContain(t, r.SafePanicValue(errors.New(canary)), canary, "panic error")
	var calls int32
	wants(t, r.SafePanicValue(&countingSealed{calls: &calls, out: "x"}), "x", "panic sealed Redact")
	if calls != 1 {
		t.Fatalf("SafePanicValue sealed calls = %d, want 1", calls)
	}
	wants(t, r.SafePanicValue(nil), "[REDACTED:nil]", "panic nil")
}

func TestScrubSecretsPatternsOverlapAndLiveness(t *testing.T) {
	r := New()
	secret := "alpha-SECRET-NOT-REAL-123456"
	if err := r.RegisterSecretString(secret); err != nil {
		t.Fatal(err)
	}
	wants(t, r.Scrub("x "+secret+" y"), "x [REDACTED:SECRET] y", "basic secret scrub")
	wants(t, r.Scrub(""), "", "empty scrub")
	wants(t, r.Scrub("no match"), "no match", "no match scrub")

	// Newline-leading secret must terminate and be removed.
	nlSecret := "\nleading-newline-secret-NOT-REAL"
	if err := r.RegisterSecretString(nlSecret); err != nil {
		t.Fatal(err)
	}
	done := make(chan string, 1)
	go func() { done <- r.Scrub("prefix" + nlSecret + "suffix\n") }()
	select {
	case out := <-done:
		mustNotContain(t, out, nlSecret, "newline-leading secret")
	case <-time.After(2 * time.Second):
		t.Fatal("Scrub hung on newline-leading registered secret")
	}

	// Overlap merge: registered secret partially overlapped by a pattern must
	// leave no prefix/suffix fragment.
	r2 := New()
	s2 := "sk-test-ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	if err := r2.RegisterSecretString(s2); err != nil {
		t.Fatal(err)
	}
	out := r2.Scrub("token=" + s2)
	mustNotContain(t, out, s2, "overlap full secret")
	mustNotContain(t, out, "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "overlap suffix fragment")
	mustNotContain(t, out, "sk-test-", "overlap prefix fragment")
	if !strings.Contains(out, "[REDACTED:SECRET]") {
		t.Fatalf("overlap merged output = %q, want SECRET token", out)
	}

	// Overlapping registered secrets merge to SECRET.
	r3 := New()
	for _, sec := range []string{"overlap-long-secret-NOT-REAL", "long-secret-NOT-REAL"} {
		if err := r3.RegisterSecretString(sec); err != nil {
			t.Fatal(err)
		}
	}
	out = r3.Scrub("x overlap-long-secret-NOT-REAL y")
	wants(t, out, "x [REDACTED:SECRET] y", "overlap secrets")

	// Custom pattern with validated name.
	r4 := New()
	if err := r4.RegisterPattern("custom_token", `TOKEN-[0-9]{4}`); err != nil {
		t.Fatalf("RegisterPattern: %v", err)
	}
	wants(t, r4.Scrub("a TOKEN-1234 b"), "a [REDACTED:PATTERN:custom_token] b", "custom pattern")
	// Deterministic pattern name by earliest match/registration order.
	if err := r4.RegisterPattern("later_pat", `TOKEN-[0-9]{2,4}`); err != nil {
		t.Fatalf("RegisterPattern 2: %v", err)
	}
	out = r4.Scrub("a TOKEN-1234 b")
	if !strings.Contains(out, "[REDACTED:PATTERN:custom_token]") {
		t.Fatalf("overlapping patterns = %q, want earliest registered pattern", out)
	}

	// Replacement text is not rescanned and scrub is idempotent.
	once := r4.Scrub("a TOKEN-1234 b")
	wants(t, r4.Scrub(once), once, "idempotent scrub")

	// Invalid UTF-8 and oversize input fail closed.
	wants(t, r.Scrub(string([]byte{0xff, 0xfe})), "[REDACTED:InvalidUTF8]", "scrub invalid UTF-8")
	wants(t, r.Scrub(strings.Repeat("a", MaxEmitBytes+1)), "[REDACTED:Oversize]", "scrub oversize")
}

func TestRegisterPatternValidation(t *testing.T) {
	r := New()
	badPatterns := []string{"", "   ", "a*", "a?", ".*", "^", "$", "(?m)^", `\b`, `x|`}
	for _, expr := range badPatterns {
		if err := r.RegisterPattern("name_ok", expr); err == nil {
			t.Errorf("RegisterPattern accepted empty/zero-width pattern %q", expr)
		}
	}
	badNames := []string{"", "has space", "UPPER!", strings.Repeat("a", 33), "bad/slash"}
	for _, name := range badNames {
		if err := r.RegisterPattern(name, `SECRET-[0-9]{4}`); err == nil {
			t.Errorf("RegisterPattern accepted invalid name %q", name)
		}
	}
	canary := "pattern-text-NOT-REAL-8383"
	if err := r.RegisterPattern("valid_name", "("+canary); err == nil {
		t.Fatal("RegisterPattern accepted invalid regexp")
	} else {
		mustNotContain(t, err.Error(), canary, "RegisterPattern error echo")
	}
	if err := r.RegisterPattern("valid_name", strings.Repeat("a", maxPatternLength+1)); err == nil {
		t.Fatal("RegisterPattern accepted oversize pattern")
	}
}

func TestIsSensitiveKeyTotalPolicy(t *testing.T) {
	r := New()
	for _, key := range []string{
		"password", "Password", "passwd", "secret", "client_secret", "token", "access_token",
		"authorization", "Authorization", "api_key", "apikey", "X-API-Key", "credential",
		"credentials", "cookie", "set_cookie", "private_key", "openai_api_key", "db_password",
	} {
		if !r.IsSensitiveKey(key) {
			t.Errorf("IsSensitiveKey(%q) = false, want true", key)
		}
		if !IsSensitiveKey(key) {
			t.Errorf("package IsSensitiveKey(%q) = false, want true", key)
		}
	}
	for _, key := range []string{"", "model", "provider", "endpoint", "request_id"} {
		if r.IsSensitiveKey(key) {
			t.Errorf("IsSensitiveKey(%q) = true, want false", key)
		}
	}
	r.AddSensitiveKey("custom_widget")
	if !r.IsSensitiveKey("custom_widget") {
		t.Fatal("AddSensitiveKey not reflected in IsSensitiveKey")
	}
	if IsSensitiveKey("custom_widget") {
		t.Fatal("custom key leaked into default registry")
	}
}

func TestRegistryCopyOnWriteSecretLifecycle(t *testing.T) {
	r := New()
	secret := []byte("cow-secret-NOT-REAL-4444")
	if err := r.RegisterSecretBytes(nil); err == nil {
		t.Fatal("empty secret accepted")
	}
	if err := r.RegisterSecretBytes(secret); err != nil {
		t.Fatal(err)
	}
	if err := r.RegisterSecretBytes(secret); err != nil {
		t.Fatal(err)
	}
	if r.SecretCount() != 1 {
		t.Fatalf("duplicate changed SecretCount=%d", r.SecretCount())
	}
	// Caller slice mutation does not affect stored copy.
	caller := append([]byte(nil), secret...)
	for i := range secret {
		secret[i] = 'x'
	}
	wants(t, r.Scrub("a "+string(caller)+" b"), "a [REDACTED:SECRET] b", "copied secret")
	if !r.UnregisterSecretBytes(caller) {
		t.Fatal("UnregisterSecretBytes returned false")
	}
	if r.UnregisterSecretBytes(caller) {
		t.Fatal("second UnregisterSecretBytes returned true")
	}
	if r.SecretCount() != 0 {
		t.Fatalf("SecretCount after unregister=%d", r.SecretCount())
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRegistryConcurrentRegisterAndScrub(t *testing.T) {
	r := New()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			b := []byte("concurrent-secret-NOT-REAL-" + string(rune('a'+n)))
			for j := 0; j < 20; j++ {
				_ = r.RegisterSecretString(string(b))
				_ = r.Scrub("prefix concurrent-secret-NOT-REAL-a suffix")
				_ = r.RedactValue("prefix concurrent-secret-NOT-REAL-a suffix")
			}
		}(i)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 100; j++ {
			_ = r.Scrub("refresh")
			_ = r.IsSensitiveKey("password")
		}
	}()
	wg.Wait()
	if r.SecretCount() == 0 {
		t.Fatal("expected some registered secrets")
	}
}

func TestCorePackageTypeCheck(t *testing.T) {
	if isCorePackageType(nil) {
		t.Fatal("nil type passed package check")
	}
	if isCorePackageType(reflect.TypeOf(time.Time{})) {
		t.Fatal("stdlib time.Time passed core package check")
	}
	if !isCorePackageType(reflect.TypeOf(Sealed{})) {
		t.Fatal("in-module sealed type failed core package check")
	}
	if !isCorePackageType(reflect.TypeOf(&countingSealed{})) {
		t.Fatal("in-module pointer type failed core package check")
	}
}

func TestScrubMidRuneRawByteSecretNeverReturnsInvalidUTF8(t *testing.T) {
	r := New()
	raw := []byte{0xC3} // first byte of UTF-8 é (C3 A9)
	if err := r.RegisterSecretBytes(raw); err != nil {
		t.Fatal(err)
	}
	input := "café"
	if !utf8.ValidString(input) {
		t.Fatal("test fixture must be valid UTF-8")
	}
	rawStr := string(raw)
	out := r.Scrub(input)
	if !utf8.ValidString(out) {
		t.Fatalf("Scrub returned invalid UTF-8 from valid input (len=%d)", len(out))
	}
	if strings.Contains(out, rawStr) {
		t.Fatal("Scrub output still contains registered raw-byte secret")
	}
	rv := r.RedactValue(input)
	if !utf8.ValidString(rv) || strings.Contains(rv, rawStr) {
		t.Fatalf("RedactValue returned invalid UTF-8 or leaked raw-byte secret (valid=%v)", utf8.ValidString(rv))
	}
	se := newSafeErrorWith(r, "CODE_OK", input)
	if !utf8.ValidString(se.Redact()) || strings.Contains(se.Redact(), rawStr) {
		t.Fatal("SafeError returned invalid UTF-8 or leaked raw-byte secret")
	}
}

func TestSafeErrorZeroValueFailClosed(t *testing.T) {
	var zero SafeError
	if got := zero.Redact(); got != "[REDACTED:Unimplemented]" {
		t.Fatalf("zero-value SafeError.Redact() = %q, want fail-closed sentinel [REDACTED:Unimplemented]", got)
	}
	if got := zero.Error(); got != zero.Redact() {
		t.Fatalf("zero-value SafeError.Error() = %q, want same fail-closed text", got)
	}
	if got := New().RedactValue(&zero); got != "[REDACTED:Unimplemented]" {
		t.Fatalf("RedactValue(zero SafeError) = %q, want fail-closed sentinel", got)
	}
}
