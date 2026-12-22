package logx

// Tests for internal/logx per 1API_REDACTION_DENY_DEFAULT_DESIGN.md §12.2-§12.3
// and acceptance criteria. Fixtures are fake values.

import (
	"bytes"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"1api.local/core/internal/redaction"
)

type record struct {
	Time  string            `json:"time"`
	Level string            `json:"level"`
	Msg   string            `json:"msg"`
	Attrs map[string]string `json:"attrs"`
}

func parseLines(t *testing.T, buf *bytes.Buffer) []record {
	t.Helper()
	var out []record
	for _, line := range strings.Split(strings.TrimRight(buf.String(), "\n"), "\n") {
		if line == "" {
			continue
		}
		if !json.Valid([]byte(line)) {
			t.Fatalf("log line is not valid JSON: %q", line)
		}
		var raw map[string]any
		if err := json.Unmarshal([]byte(line), &raw); err != nil {
			t.Fatalf("unmarshal log line: %v", err)
		}
		for _, k := range []string{"time", "level", "msg", "attrs"} {
			if _, ok := raw[k]; !ok {
				t.Fatalf("log line missing field %q: %q", k, line)
			}
		}
		if len(raw) != 4 {
			t.Fatalf("log line has %d top-level fields, want fixed 4: %q", len(raw), line)
		}
		attrsRaw, ok := raw["attrs"].(map[string]any)
		if !ok {
			t.Fatalf("attrs is not an object: %q", line)
		}
		for k, v := range attrsRaw {
			if _, ok := v.(string); !ok {
				t.Fatalf("attr %q is not a JSON string: %T", k, v)
			}
		}
		var rec record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("unmarshal typed record: %v", err)
		}
		if _, err := time.Parse(time.RFC3339Nano, rec.Time); err != nil {
			t.Fatalf("time %q not RFC3339Nano: %v", rec.Time, err)
		}
		switch rec.Level {
		case "debug", "info", "warn", "error":
		default:
			t.Fatalf("invalid level token %q", rec.Level)
		}
		out = append(out, rec)
	}
	return out
}

func newLogger(t *testing.T, w io.Writer, opts Options) *Logger {
	t.Helper()
	l, err := New(w, opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return l
}

func fixedNow() time.Time {
	return time.Date(2026, 12, 16, 10, 11, 12, 123456789, time.UTC)
}

func TestTypedAttrsAllowlistedRenderingAndSchema(t *testing.T) {
	var buf bytes.Buffer
	l := newLogger(t, &buf, Options{Level: LevelDebug, Now: fixedNow})
	l.Debug("dbg")
	l.Info("hello",
		String("s", "value"),
		Bool("b", true),
		Int("i", -7),
		Uint("u", 9),
		Float("f", 1.5),
		Time("ts", time.Date(2026, 1, 2, 3, 4, 5, 6, time.FixedZone("x", 3600))),
		Duration("d", 1500*time.Millisecond),
	)
	l.Warn("w")
	l.Error("e")

	recs := parseLines(t, &buf)
	if len(recs) != 4 {
		t.Fatalf("got %d records, want 4", len(recs))
	}
	if recs[0].Level != "debug" || recs[1].Level != "info" || recs[2].Level != "warn" || recs[3].Level != "error" {
		t.Fatalf("levels = %v %v %v %v", recs[0].Level, recs[1].Level, recs[2].Level, recs[3].Level)
	}
	if recs[1].Time != "2026-12-16T10:11:12.123456789Z" {
		t.Fatalf("time = %q", recs[1].Time)
	}
	wantAttrs := map[string]string{
		"s": "value", "b": "true", "i": "-7", "u": "9", "f": "1.5",
		"ts": "2026-01-02T02:04:05.000000006Z", "d": "1.5s",
	}
	if len(recs[1].Attrs) != len(wantAttrs) {
		t.Fatalf("attrs count = %d, want %d (%v)", len(recs[1].Attrs), len(wantAttrs), recs[1].Attrs)
	}
	for k, want := range wantAttrs {
		if recs[1].Attrs[k] != want {
			t.Errorf("attr %q = %q, want %q", k, recs[1].Attrs[k], want)
		}
	}
	// Fixed field order and one attrs level.
	line := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")[1]
	ti, li, mi, ai := strings.Index(line, `"time":`), strings.Index(line, `"level":`), strings.Index(line, `"msg":`), strings.Index(line, `"attrs":`)
	if !(ti >= 0 && ti < li && li < mi && mi < ai) {
		t.Fatalf("unexpected fixed field order in %q", line)
	}
	if !strings.HasPrefix(line, `{"time":"`) || !strings.HasSuffix(line, "}}") {
		t.Fatalf("unexpected JSON line shape: %q", line)
	}
}

func TestFloatNonFiniteRenderedAsJSONStrings(t *testing.T) {
	var buf bytes.Buffer
	l := newLogger(t, &buf, Options{Now: fixedNow})
	l.Info("floats", Float("nan", nan()), Float("pinf", inf(1)), Float("ninf", inf(-1)))
	rec := parseLines(t, &buf)[0]
	if rec.Attrs["nan"] != "NaN" || rec.Attrs["pinf"] != "+Inf" || rec.Attrs["ninf"] != "-Inf" {
		t.Fatalf("non-finite float attrs = %v", rec.Attrs)
	}
	// Ensure JSON string encoding was used (quoted values).
	if !strings.Contains(buf.String(), `"nan":"NaN"`) || !strings.Contains(buf.String(), `"pinf":"+Inf"`) || !strings.Contains(buf.String(), `"ninf":"-Inf"`) {
		t.Fatalf("non-finite floats not emitted as JSON strings: %s", buf.String())
	}
}

func nan() float64 { var z float64; return z / z }
func inf(s int) float64 {
	var z float64
	if s < 0 {
		return -1 / z
	}
	return 1 / z
}

// opaqueAttrValue counts method calls; none may be invoked by logx/redaction.
type opaqueValue struct {
	canary   string
	StrCalls *int32
	ErrCalls *int32
}

func (o *opaqueValue) String() string { atomic.AddInt32(o.StrCalls, 1); return o.canary }
func (o *opaqueValue) Error() string  { atomic.AddInt32(o.ErrCalls, 1); return o.canary }

type sealedLogValue struct {
	redaction.Sealed
	calls *int32
	out   string
}

func (s *sealedLogValue) Redact() string {
	atomic.AddInt32(s.calls, 1)
	return s.out
}

func TestAnyAndErrOpaqueNoCallsAndSafeError(t *testing.T) {
	var sc, ec int32
	canary := "logx-opaque-canary-NOT-REAL-8282"
	sealed := &sealedLogValue{calls: &sc, out: "sealed-safe " + canary}
	_ = redaction.Default().RegisterSecretString(canary)
	t.Cleanup(func() { _ = redaction.Default().UnregisterSecretString(canary) })

	safeErr := redaction.NewSafeError("STARTUP_FAILED", "safe detail "+canary)
	opaqueErr := &opaqueValue{canary: canary, StrCalls: &sc, ErrCalls: &ec}

	cases := []struct {
		name string
		attr Attr
		want string
	}{
		{"Any string", Any("a", "text"), "text"},
		{"Any int", Any("a", 42), "42"},
		{"Any bounded slice", Any("a", []string{canary}), "[REDACTED:[]string]"},
		{"Any map", Any("a", map[string]string{"password": canary}), "[REDACTED:map[string]string]"},
		{"Any struct", Any("a", struct{ A string }{canary}), "[REDACTED:struct { A string }]"},
		{"Any Attr opaque", Any("a", String("inner", "x")), "[REDACTED:logx.Attr]"},
		{"Any sealed", Any("a", sealed), "sealed-safe [REDACTED:SECRET]"},
		{"Err opaque", Err("error", opaqueErr), "[REDACTED:*logx.opaqueValue]"},
		{"Err safe", Err("error", safeErr), "STARTUP_FAILED: safe detail [REDACTED:SECRET]"},
		{"Err wrapped", Err("error", errors.New(canary)), "[REDACTED:*errors.errorString]"},
		{"Err nil", Err("error", nil), "[REDACTED:nil]"},
		{"Any nil", Any("a", nil), "[REDACTED:nil]"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := captureOne(t, tc.attr)
			if out.Attrs["a"] != tc.want && out.Attrs["error"] != tc.want {
				t.Fatalf("attr rendered = %v, want %q", out.Attrs, tc.want)
			}
			for _, v := range out.Attrs {
				if strings.Contains(v, canary) {
					t.Fatal("canary leaked into log output")
				}
			}
		})
	}
	if sc != 1 {
		t.Fatalf("sealed Redact calls = %d, want 1 (only non-sensitive Any case)", sc)
	}
	if ec != 0 {
		t.Fatalf("opaque Error() calls = %d, want 0", ec)
	}
}

func captureOne(t *testing.T, attr Attr) record {
	t.Helper()
	var buf bytes.Buffer
	l := newLogger(t, &buf, Options{Now: fixedNow})
	l.Info("msg", attr)
	recs := parseLines(t, &buf)
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
	return recs[0]
}

func TestSensitiveKeyTotalBeforeLayer1(t *testing.T) {
	var calls int32
	canary := "sensitive-canary-NOT-REAL-9393"
	msgCanary := "message-value-NOT-REAL-9494"
	sealed := &sealedLogValue{calls: &calls, out: canary}
	opaque := &opaqueValue{canary: canary, StrCalls: &calls, ErrCalls: &calls}

	sensitiveKeys := []string{"password", "authorization", "api_key", "token", "credential", "cookie", "private_key", "db_password"}
	kindSuffixes := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"}
	buildAttrs := func(kind int) []Attr {
		attrs := make([]Attr, 0, len(sensitiveKeys))
		for i, base := range sensitiveKeys {
			key := base + "_" + kindSuffixes[kind]
			if kind%2 == 0 {
				key = base + "_x" + kindSuffixes[kind] + string(rune('a'+i%3))
			}
			var attr Attr
			switch kind {
			case 0:
				attr = String(key, canary)
			case 1:
				attr = Bool(key, true)
			case 2:
				attr = Int(key, 7)
			case 3:
				attr = Uint(key, 8)
			case 4:
				attr = Float(key, 1.5)
			case 5:
				attr = Time(key, fixedNow())
			case 6:
				attr = Duration(key, time.Second)
			case 7:
				attr = Any(key, canary)
			case 8:
				attr = Any(key, sealed)
			default:
				attr = Err(key, opaque)
			}
			attrs = append(attrs, attr)
		}
		return attrs
	}

	var lastKeys map[string]bool
	for kind := 0; kind < 10; kind++ {
		attrs := buildAttrs(kind)
		// Ensure keys are unique within a record.
		seen := map[string]bool{}
		for _, a := range attrs {
			if seen[a.key] {
				t.Fatalf("test bug: duplicate key %q in kind %d", a.key, kind)
			}
			seen[a.key] = true
		}
		lastKeys = seen
		var buf bytes.Buffer
		l := newLogger(t, &buf, Options{Now: fixedNow})
		l.Info("message "+msgCanary+" kind", append(attrs, String("safe", "ok"))...)
		raw := buf.String()
		if strings.Contains(raw, canary) {
			t.Fatalf("kind %d: sensitive-key value canary leaked", kind)
		}
		rec := parseLines(t, &buf)[0]
		if len(rec.Attrs) != len(attrs)+1 {
			t.Fatalf("kind %d: attrs count = %d, want %d", kind, len(rec.Attrs), len(attrs)+1)
		}
		for key := range seen {
			if rec.Attrs[key] != "[REDACTED:SensitiveKey]" {
				t.Errorf("kind %d: sensitive attr %q = %q, want [REDACTED:SensitiveKey]", kind, key, rec.Attrs[key])
			}
		}
		if rec.Attrs["safe"] != "ok" {
			t.Fatalf("kind %d: safe attr = %q", kind, rec.Attrs["safe"])
		}
		// Message strings are not sensitive-key matched; layer 1/2 only.
		if rec.Msg != "message "+msgCanary+" kind" {
			t.Fatalf("kind %d: message unexpectedly sensitive-key matched: %q", kind, rec.Msg)
		}
	}
	_ = lastKeys
	if calls != 0 {
		t.Fatalf("Redact/String/Error methods called %d times under sensitive keys, want 0", calls)
	}
}

func TestKeyValidationZeroAttrDuplicateAndReservedPrefix(t *testing.T) {
	var buf bytes.Buffer
	l := newLogger(t, &buf, Options{Now: fixedNow})
	// Zero-value Attr, invalid keys and duplicate valid keys.
	l.Info("msg",
		Attr{},
		String("badkey!", "secret-should-not-be-echoed"),
		String("UPPER", "x"),
		String("logx_reserved", "x"),
		String("a", "first"),
		String("a", "second"),
	)
	rec := parseLines(t, &buf)[0]
	if rec.Attrs["a"] != "first" {
		t.Fatalf("duplicate key handling: a=%q", rec.Attrs["a"])
	}
	if rec.Attrs["logx_error"] != "[REDACTED:KeyInvalid]" {
		t.Fatalf("logx_error = %q, want KeyInvalid (invalid takes precedence)", rec.Attrs["logx_error"])
	}
	if len(rec.Attrs) != 2 {
		t.Fatalf("attrs = %v, want only a and logx_error", rec.Attrs)
	}
	raw := buf.String()
	for _, bad := range []string{"badkey!", "UPPER", "logx_reserved", "secret-should-not-be-echoed"} {
		if strings.Contains(raw, bad) {
			t.Fatalf("invalid key/value %q echoed in output", bad)
		}
	}

	// Duplicate-only marker.
	buf.Reset()
	l.Info("msg", String("dup", "1"), String("dup", "2"))
	rec = parseLines(t, &buf)[0]
	if rec.Attrs["logx_error"] != "[REDACTED:DuplicateKey]" || rec.Attrs["dup"] != "1" {
		t.Fatalf("duplicate marker attrs = %v", rec.Attrs)
	}

	// Long key (>64 bytes) invalid.
	buf.Reset()
	l.Info("msg", String(strings.Repeat("a", 65), "v"))
	rec = parseLines(t, &buf)[0]
	if rec.Attrs["logx_error"] != "[REDACTED:KeyInvalid]" || len(rec.Attrs) != 1 {
		t.Fatalf("long key attrs = %v", rec.Attrs)
	}
}

func TestMessageLayer1And2(t *testing.T) {
	canary := "message-canary-NOT-REAL-1717"
	_ = redaction.Default().RegisterSecretString(canary)
	t.Cleanup(func() { _ = redaction.Default().UnregisterSecretString(canary) })

	var buf bytes.Buffer
	l := newLogger(t, &buf, Options{Now: fixedNow})
	l.Info("contains " + canary)
	l.Info(string([]byte{0xff, 0xfe}))
	l.Info(strings.Repeat("m", redaction.MaxValueBytes+1))
	recs := parseLines(t, &buf)
	if recs[0].Msg != "contains [REDACTED:SECRET]" {
		t.Fatalf("scrubbed message = %q", recs[0].Msg)
	}
	if recs[1].Msg != "[REDACTED:InvalidUTF8]" {
		t.Fatalf("invalid UTF-8 message = %q", recs[1].Msg)
	}
	if recs[2].Msg != "[REDACTED:Oversize]" {
		t.Fatalf("oversize message = %q", recs[2].Msg)
	}
}

func TestBoundsMaxAttrsValueAndLineFallbacks(t *testing.T) {
	// MaxAttrs exceeded -> Oversize fallback with empty attrs.
	var buf bytes.Buffer
	l := newLogger(t, &buf, Options{Now: fixedNow})
	attrs := make([]Attr, 33)
	for i := range attrs {
		attrs[i] = String("k"+string(rune('a'+i%26)), "v")
	}
	l.Info("too many", attrs...)
	rec := parseLines(t, &buf)[0]
	if rec.Msg != "[REDACTED:Oversize]" || len(rec.Attrs) != 0 {
		t.Fatalf("MaxAttrs fallback = %+v", rec)
	}

	// Oversize string value -> whole-value Oversize placeholder, not partial.
	buf.Reset()
	l.Info("v", String("big", strings.Repeat("v", redaction.MaxValueBytes+1)))
	rec = parseLines(t, &buf)[0]
	if rec.Attrs["big"] != "[REDACTED:Oversize]" {
		t.Fatalf("oversize attr = %q", rec.Attrs["big"])
	}

	// Record > MaxEmitBytes with individually valid values -> Oversize fallback.
	buf.Reset()
	bigAttrs := make([]Attr, 0, 30)
	for i := 0; i < 25; i++ {
		key := "k" + strings.Repeat("x", i%3) + string(rune('a'+i))
		bigAttrs = append(bigAttrs, String(key, strings.Repeat("q", 350)))
	}
	l.Info("bigrecord", bigAttrs...)
	rec = parseLines(t, &buf)[0]
	if rec.Msg != "[REDACTED:Oversize]" || len(rec.Attrs) != 0 {
		t.Fatalf("MaxEmitBytes fallback = msg %q attrs %d", rec.Msg, len(rec.Attrs))
	}
}

type errWriter struct{ err error }

func (w errWriter) Write(p []byte) (int, error) { return 0, w.err }

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) / 2, nil }

func TestWriterErrorAndShortWriteDropRecord(t *testing.T) {
	for _, w := range map[string]io.Writer{"error": errWriter{errors.New("disk full")}, "short": shortWriter{}} {
		l := newLogger(t, w, Options{Now: fixedNow})
		l.Info("dropped") // must not panic
	}
	// Writer that records writes to verify a short write is not retried.
	var calls int32
	cw := writerFunc(func(p []byte) (int, error) {
		atomic.AddInt32(&calls, 1)
		return len(p) - 1, nil
	})
	l := newLogger(t, cw, Options{Now: fixedNow})
	l.Info("once")
	if calls != 1 {
		t.Fatalf("short write triggered %d Write calls, want 1 (no retry)", calls)
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestWriterPanicUnlocksMutexAndFallsBack(t *testing.T) {
	var mu sync.Mutex
	var writes [][]byte
	panicFirst := writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		writes = append(writes, append([]byte(nil), p...))
		if len(writes) == 1 {
			panic("writer canary-NOT-REAL")
		}
		return len(p), nil
	})
	l := newLogger(t, panicFirst, Options{Now: fixedNow})
	l.Info("first record")
	mu.Lock()
	n := len(writes)
	first := string(writes[0])
	second := ""
	if n > 1 {
		second = string(writes[1])
	}
	mu.Unlock()
	if n != 2 {
		t.Fatalf("writes = %d, want 2 (record + fallback)", n)
	}
	if !strings.Contains(second, `"msg":"[REDACTED:LogError]"`) {
		t.Fatalf("fallback write = %q", second)
	}
	if strings.Contains(first+second, "canary-NOT-REAL") {
		t.Fatal("panic value leaked")
	}
	// Mutex must be unlocked: a subsequent call must not deadlock.
	done := make(chan struct{})
	go func() {
		l.Info("after panic")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("logger mutex remained locked after writer panic")
	}
}

func TestWriterAlwaysPanicsDoesNotRepanic(t *testing.T) {
	l := newLogger(t, writerFunc(func([]byte) (int, error) { panic("always") }), Options{Now: fixedNow})
	l.Info("m")
	l.Error("m2")
	done := make(chan struct{})
	go func() {
		l.Warn("m3")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("logger deadlocked after repeated writer panics")
	}
}

func TestNilLoggerDiscardAndOptionsValidation(t *testing.T) {
	var nilLogger *Logger
	nilLogger.Debug("m", String("k", "v"))
	nilLogger.Info("m")
	nilLogger.Warn("m")
	nilLogger.Error("m")
	if sl := nilLogger.StdLogger(); sl == nil {
		t.Fatal("nil *Logger.StdLogger() returned nil")
	} else if _, err := sl.Writer().Write([]byte("discard me\n")); err != nil {
		t.Fatalf("nil StdLogger Write error: %v", err)
	}

	d := Discard()
	if d == nil {
		t.Fatal("Discard returned nil")
	}
	d.Info("m", String("k", "v"))
	if d.StdLogger() == nil {
		t.Fatal("Discard().StdLogger() returned nil")
	}

	// nil writer is treated as io.Discard and never panics.
	nl := newLogger(t, nil, Options{Now: fixedNow})
	nl.Info("discarded")
	nl.StdLogger().Writer().Write([]byte("x\n"))

	for _, lvl := range []Level{Level(-2), Level(-100), Level(3), Level(99)} {
		if _, err := New(io.Discard, Options{Level: lvl}); err == nil {
			t.Errorf("New accepted invalid Level %d", lvl)
		}
	}
	for _, lvl := range []Level{LevelDebug, LevelInfo, LevelWarn, LevelError} {
		if _, err := New(io.Discard, Options{Level: lvl}); err != nil {
			t.Errorf("New rejected valid Level %d: %v", lvl, err)
		}
	}
}

func TestLevelFilteringAndClockInjection(t *testing.T) {
	var buf bytes.Buffer
	// Zero Options.Level = Info: debug filtered.
	l := newLogger(t, &buf, Options{})
	l.Debug("hidden")
	l.Info("shown")
	if strings.Contains(buf.String(), "hidden") {
		t.Fatal("Debug record emitted at default LevelInfo")
	}
	rec := parseLines(t, &buf)[0]
	if rec.Msg != "shown" {
		t.Fatalf("msg = %q", rec.Msg)
	}
	if _, err := time.Parse(time.RFC3339Nano, rec.Time); err != nil {
		t.Fatalf("default clock time invalid: %v", err)
	}

	buf.Reset()
	l = newLogger(t, &buf, Options{Level: LevelWarn, Now: fixedNow})
	l.Info("hidden")
	l.Warn("warn")
	l.Error("error")
	recs := parseLines(t, &buf)
	if len(recs) != 2 || recs[0].Msg != "warn" || recs[1].Msg != "error" {
		t.Fatalf("LevelWarn filtering records = %+v", recs)
	}
	if recs[0].Time != "2026-12-16T10:11:12.123456789Z" {
		t.Fatalf("injected clock time = %q", recs[0].Time)
	}

	// Non-UTC injected time renders UTC RFC3339Nano.
	buf.Reset()
	loc := time.Date(2026, 1, 2, 3, 4, 5, 6, time.FixedZone("x", 3600))
	l = newLogger(t, &buf, Options{Now: func() time.Time { return loc }})
	l.Info("tz")
	if got := parseLines(t, &buf)[0].Time; got != "2026-01-02T02:04:05.000000006Z" {
		t.Fatalf("UTC normalized time = %q", got)
	}
}

func TestFinalLineScrubAndInvalidJSONFallback(t *testing.T) {
	canary := "final-line-canary-NOT-REAL-5151"
	_ = redaction.Default().RegisterSecretString(canary)
	t.Cleanup(func() { _ = redaction.Default().UnregisterSecretString(canary) })

	var buf bytes.Buffer
	l := newLogger(t, &buf, Options{Now: fixedNow})
	l.Info("hello", String("note", "prefix "+canary+" suffix"))
	rec := parseLines(t, &buf)[0]
	if strings.Contains(buf.String(), canary) {
		t.Fatal("final-line scrub missed canary")
	}
	if rec.Attrs["note"] != "prefix [REDACTED:SECRET] suffix" {
		t.Fatalf("attr after scrub = %q", rec.Attrs["note"])
	}

	// A registered secret matching JSON structure breaks JSON; the record must
	// fail closed to the fixed LogError fallback (never emit invalid JSON).
	buf.Reset()
	structural := `","attrs":{"a":"`
	if err := redaction.Default().RegisterSecretString(structural); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = redaction.Default().UnregisterSecretString(structural) })
	l.Info("hello", String("a", "value"))
	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	if len(lines) != 1 {
		t.Fatalf("got %d lines, want 1 fallback line", len(lines))
	}
	if !json.Valid([]byte(lines[0])) {
		t.Fatalf("fallback line is not valid JSON: %q", lines[0])
	}
	rec = parseLines(t, &buf)[0]
	if rec.Msg != "[REDACTED:LogError]" || len(rec.Attrs) != 0 {
		t.Fatalf("invalid JSON fallback = %+v", rec)
	}
	if strings.Contains(lines[0], structural) {
		t.Fatal("structural secret leaked in fallback")
	}
}

func TestPanicGuardPipelineAndEncoder(t *testing.T) {
	// Pipeline panic (injected clock) on first call only: fallback record must
	// use the second clock result, contain LogError and no input data.
	var buf bytes.Buffer
	var calls int32
	clock := func() time.Time {
		if atomic.AddInt32(&calls, 1) == 1 {
			panic("clock canary-NOT-REAL")
		}
		return fixedNow()
	}
	l := newLogger(t, &buf, Options{Now: clock})
	l.Info("input canary-NOT-REAL", String("k", "v"))
	rec := parseLines(t, &buf)[0]
	if rec.Msg != "[REDACTED:LogError]" || len(rec.Attrs) != 0 {
		t.Fatalf("pipeline panic fallback = %+v", rec)
	}
	if strings.Contains(buf.String(), "canary-NOT-REAL") {
		t.Fatal("panic value or input leaked in fallback")
	}

	// Encoder error -> LogError fallback (fallback uses fixed encoding).
	buf.Reset()
	l = newLogger(t, &buf, Options{Now: fixedNow})
	l.marshal = func(any) ([]byte, error) { return nil, errors.New("encoder failure") }
	l.Info("hello", String("k", "v"))
	rec = parseLines(t, &buf)[0]
	if rec.Msg != "[REDACTED:LogError]" || len(rec.Attrs) != 0 {
		t.Fatalf("encoder error fallback = %+v", rec)
	}

	// Encoder panic -> LogError fallback, no re-panic.
	buf.Reset()
	l = newLogger(t, &buf, Options{Now: fixedNow})
	l.marshal = func(any) ([]byte, error) { panic("encoder panic") }
	l.Info("hello")
	rec = parseLines(t, &buf)[0]
	if rec.Msg != "[REDACTED:LogError]" {
		t.Fatalf("encoder panic fallback = %+v", rec)
	}
}

type blockingSealed struct {
	redaction.Sealed
	started chan struct{}
	release chan struct{}
}

func (b *blockingSealed) Redact() string {
	close(b.started)
	<-b.release
	return "slow-redacted"
}

func TestRenderOutsideLoggerMutex(t *testing.T) {
	var buf lockedBuf
	l := newLogger(t, &buf, Options{Now: fixedNow})
	block := &blockingSealed{started: make(chan struct{}), release: make(chan struct{})}
	slowDone := make(chan struct{})
	go func() {
		l.Info("slow", Any("slow", block))
		close(slowDone)
	}()
	select {
	case <-block.started:
	case <-time.After(2 * time.Second):
		t.Fatal("slow Redact did not start")
	}
	fastDone := make(chan struct{})
	go func() {
		l.Info("fast")
		close(fastDone)
	}()
	select {
	case <-fastDone:
	case <-time.After(1 * time.Second):
		close(block.release)
		t.Fatal("second log call blocked while slow Redact rendered (logger mutex held during render)")
	}
	close(block.release)
	select {
	case <-slowDone:
	case <-time.After(2 * time.Second):
		t.Fatal("slow log call did not finish after release")
	}
}

type lockedBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func TestStdLoggerAdapterScrubsAndTrims(t *testing.T) {
	canary := "stdlogger-canary-NOT-REAL-6262"
	_ = redaction.Default().RegisterSecretString(canary)
	t.Cleanup(func() { _ = redaction.Default().UnregisterSecretString(canary) })

	var buf bytes.Buffer
	l := newLogger(t, &buf, Options{Now: fixedNow})
	sl := l.StdLogger()
	if sl == nil {
		t.Fatal("StdLogger returned nil")
	}
	if _, err := sl.Writer().Write([]byte("direct " + canary + "\r\n")); err != nil {
		t.Fatalf("adapter Write error: %v", err)
	}
	recs := parseLines(t, &buf)
	if len(recs) != 1 || recs[0].Level != "error" {
		t.Fatalf("StdLogger records = %+v", recs)
	}
	if recs[0].Msg != "direct [REDACTED:SECRET]" {
		t.Fatalf("StdLogger message = %q (trailing CR/LF should be trimmed and canary scrubbed)", recs[0].Msg)
	}
	if strings.Contains(buf.String(), canary) {
		t.Fatal("StdLogger leaked canary")
	}
}

func TestNoNestingFlatSchema(t *testing.T) {
	var buf bytes.Buffer
	l := newLogger(t, &buf, Options{Now: fixedNow})
	canary := "nested-canary-NOT-REAL-7373"
	l.Info("msg",
		Any("slice", []any{map[string]any{"password": canary}}),
		Any("attr", String("inner", canary)),
		Any("map", map[string]string{"k": canary}),
	)
	rec := parseLines(t, &buf)[0]
	if len(rec.Attrs) != 3 {
		t.Fatalf("attrs count = %d", len(rec.Attrs))
	}
	if rec.Attrs["slice"] != "[REDACTED:[]interface {}]" {
		t.Fatalf("slice attr = %q", rec.Attrs["slice"])
	}
	if rec.Attrs["attr"] != "[REDACTED:logx.Attr]" {
		t.Fatalf("nested Attr attr = %q", rec.Attrs["attr"])
	}
	if !strings.HasPrefix(rec.Attrs["map"], "[REDACTED:map[") {
		t.Fatalf("map attr = %q", rec.Attrs["map"])
	}
	if strings.Contains(buf.String(), canary) {
		t.Fatal("nested canary leaked")
	}
}

func receiverTypeName(fl *ast.FieldList) string {
	if fl == nil || len(fl.List) == 0 {
		return ""
	}
	switch t := fl.List[0].Type.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		if id, ok := t.X.(*ast.Ident); ok {
			return id.Name
		}
	}
	return ""
}

func TestExportedAPISurfaceHasNoGroupOrSlogSymbols(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	fset := token.NewFileSet()
	exportedFuncs := map[string]bool{}
	exportedTypes := map[string]*ast.TypeSpec{}
	exportedMethods := map[string]bool{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(".", entry.Name()), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", entry.Name(), err)
		}
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if !d.Name.IsExported() {
					continue
				}
				if d.Recv != nil {
					recv := receiverTypeName(d.Recv)
					if recv != "" && ast.IsExported(recv) {
						exportedMethods[d.Name.Name] = true
					}
					continue
				}
				exportedFuncs[d.Name.Name] = true
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					if ts, ok := spec.(*ast.TypeSpec); ok && ts.Name.IsExported() {
						exportedTypes[ts.Name.Name] = ts
					}
				}
			}
		}
	}
	wantFuncs := []string{"New", "Discard", "String", "Bool", "Int", "Uint", "Float", "Time", "Duration", "Any", "Err"}
	for _, name := range wantFuncs {
		if !exportedFuncs[name] {
			t.Errorf("expected exported function %s missing", name)
		}
		delete(exportedFuncs, name)
	}
	if len(exportedFuncs) != 0 {
		t.Errorf("unexpected exported functions: %v", exportedFuncs)
	}
	for _, name := range []string{"Level", "Options", "Logger", "Attr"} {
		if exportedTypes[name] == nil {
			t.Errorf("expected exported type %s missing", name)
		}
	}
	for _, name := range []string{"Debug", "Info", "Warn", "Error", "StdLogger"} {
		if !exportedMethods[name] {
			t.Errorf("expected Logger method %s missing", name)
		}
		delete(exportedMethods, name)
	}
	if len(exportedMethods) != 0 {
		t.Errorf("unexpected exported methods: %v", exportedMethods)
	}
	for _, forbidden := range []string{"WithGroup", "WithAttrs", "With", "Group", "Slog", "SlogHandler", "Handler"} {
		if exportedFuncs[forbidden] || exportedMethods[forbidden] || exportedTypes[forbidden] != nil {
			t.Errorf("forbidden exported symbol %s present", forbidden)
		}
	}
	// Attr must have only unexported fields.
	attrSpec := exportedTypes["Attr"]
	st, ok := attrSpec.Type.(*ast.StructType)
	if !ok {
		t.Fatal("Attr is not a struct")
	}
	for _, f := range st.Fields.List {
		if len(f.Names) == 0 {
			t.Errorf("Attr has embedded/anonymous field")
		}
		for _, n := range f.Names {
			if n.IsExported() {
				t.Errorf("Attr has exported field %s", n.Name)
			}
		}
	}
	// Logger must have only unexported fields.
	loggerStruct, ok := exportedTypes["Logger"].Type.(*ast.StructType)
	if !ok {
		t.Fatal("Logger is not a struct")
	}
	for _, f := range loggerStruct.Fields.List {
		for _, n := range f.Names {
			if n.IsExported() {
				t.Errorf("Logger has exported field %s", n.Name)
			}
		}
	}
}

func TestSensitiveKeyExactKeysSurviveFinalLineScrub(t *testing.T) {
	keys := []string{"password", "token", "authorization", "api_key", "secret", "cookie", "private_key"}
	canary := "exact-key-canary-NOT-REAL-7878"
	var calls int32
	sealed := &sealedLogValue{calls: &calls, out: canary}
	build := func(kind int, key string) Attr {
		switch kind {
		case 0:
			return String(key, canary)
		case 1:
			return Bool(key, true)
		case 2:
			return Int(key, 7)
		case 3:
			return Uint(key, 8)
		case 4:
			return Float(key, 1.5)
		case 5:
			return Time(key, fixedNow())
		case 6:
			return Duration(key, time.Second)
		case 7:
			return Any(key, canary)
		case 8:
			return Any(key, sealed)
		default:
			return Err(key, errors.New(canary))
		}
	}
	for kind := 0; kind < 10; kind++ {
		var buf bytes.Buffer
		l := newLogger(t, &buf, Options{Now: fixedNow})
		attrs := make([]Attr, 0, len(keys))
		for _, k := range keys {
			attrs = append(attrs, build(kind, k))
		}
		l.Info("exact sensitive keys", attrs...)
		recs := parseLines(t, &buf)
		if len(recs) != 1 {
			t.Fatalf("kind %d: got %d records, want 1; logs=%s", kind, len(recs), buf.String())
		}
		rec := recs[0]
		if rec.Msg != "exact sensitive keys" {
			t.Fatalf("kind %d: record was dropped/corrupted by final-line scrub: msg=%q attrs=%v", kind, rec.Msg, rec.Attrs)
		}
		if len(rec.Attrs) != len(keys) {
			t.Fatalf("kind %d: attrs count = %d, want %d (%v)", kind, len(rec.Attrs), len(keys), rec.Attrs)
		}
		for _, k := range keys {
			if rec.Attrs[k] != "[REDACTED:SensitiveKey]" {
				t.Errorf("kind %d: attr %q = %q, want [REDACTED:SensitiveKey]", kind, k, rec.Attrs[k])
			}
		}
		if strings.Contains(buf.String(), canary) {
			t.Fatalf("kind %d: canary leaked in output", kind)
		}
	}
	if calls != 0 {
		t.Fatalf("sealed Redact calls under sensitive keys = %d, want 0", calls)
	}
}

func TestPackageDocCommentAttached(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	fset := token.NewFileSet()
	found := false
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(".", entry.Name()), nil, parser.ParseComments)
		if err != nil {
			t.Fatalf("parse %s: %v", entry.Name(), err)
		}
		if f.Doc != nil && strings.Contains(f.Doc.Text(), "Package logx") {
			found = true
		}
	}
	if !found {
		t.Fatal("internal/logx has no attached package doc comment containing 'Package logx' (go doc shows no synopsis)")
	}
}
