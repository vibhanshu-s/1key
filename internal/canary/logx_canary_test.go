package canary

// logx canary tests for the logging boundary:
// logx surface canary across messages/attrs/sensitive keys/opaque values/
// sealed Redact()/StdLogger/panic/edge cases, plus placeholder-spoof,
// JSON-syntax secret and idempotence vectors where applicable.

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"1api.local/core/internal/logx"
	"1api.local/core/internal/redaction"
)

type logRecord struct {
	Time  string            `json:"time"`
	Level string            `json:"level"`
	Msg   string            `json:"msg"`
	Attrs map[string]string `json:"attrs"`
}

func canaryNow() time.Time {
	return time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
}

func canaryLogger(t *testing.T, buf *bytes.Buffer, reg *redaction.Registry) *logx.Logger {
	t.Helper()
	l, err := logx.New(buf, logx.Options{Level: logx.LevelDebug, Registry: reg, Now: canaryNow})
	if err != nil {
		t.Fatalf("logx.New: %v", err)
	}
	return l
}

func parseCanaryLogLines(t *testing.T, raw string) []logRecord {
	t.Helper()
	var recs []logRecord
	for _, line := range strings.Split(strings.TrimRight(raw, "\n"), "\n") {
		if line == "" {
			continue
		}
		if !json.Valid([]byte(line)) {
			t.Fatalf("log line is not valid JSON: %q", line)
		}
		var generic map[string]any
		if err := json.Unmarshal([]byte(line), &generic); err != nil {
			t.Fatalf("unmarshal log line: %v", err)
		}
		if len(generic) != 4 {
			t.Fatalf("log line has %d top-level fields, want 4: %q", len(generic), line)
		}
		for _, key := range []string{"time", "level", "msg", "attrs"} {
			if _, ok := generic[key]; !ok {
				t.Fatalf("log line missing %q: %q", key, line)
			}
		}
		attrsRaw, ok := generic["attrs"].(map[string]any)
		if !ok {
			t.Fatalf("attrs is not an object: %q", line)
		}
		for k, v := range attrsRaw {
			if _, ok := v.(string); !ok {
				t.Fatalf("attr %q is not a JSON string: %T", k, v)
			}
		}
		var rec logRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("unmarshal typed record: %v", err)
		}
		if _, err := time.Parse(time.RFC3339Nano, rec.Time); err != nil {
			t.Fatalf("time %q not RFC3339Nano: %v", rec.Time, err)
		}
		recs = append(recs, rec)
	}
	return recs
}

func TestT030LogxSurfaceCanaryAllPaths(t *testing.T) {
	reg := redaction.New()
	regC := NewRegistered("logx")
	patC := NewPatterned("logxpat")
	unregC := NewUnregistered("logxunreg")
	if err := Register(reg, regC); err != nil {
		t.Fatalf("Register: %v", err)
	}
	var buf bytes.Buffer
	l := canaryLogger(t, &buf, reg)

	calls := &callCounters{}
	opaque := opaqueStruct{Exported: regC.Value, hidden: unregC.Value, canary: regC.Value, calls: calls}
	se := &statefulError{canary: regC.Value, calls: calls}
	var leakCalls int32
	leaking := leakingSealed{calls: &leakCalls, out: "leaked " + regC.Value}
	var panicCalls int32
	ps := panicSealed{calls: &panicCalls, secret: regC.Value}
	unregOpaque := map[string]any{"secret": unregC.Value}

	l.Info("msg "+regC.Value+" and "+patC.Value,
		logx.String("note", "note "+regC.Value),
		logx.Bool("flag", true),
		logx.Int("n", -3),
		logx.Uint("u", 4),
		logx.Float("f", 1.25),
		logx.Time("ts", canaryNow()),
		logx.Duration("d", time.Second),
		logx.Any("any_value", regC.Value),
		logx.Any("pattern_value", patC.Value),
		logx.Any("opaque", opaque),
		logx.Err("err_stateful", se),
		logx.Any("sealed_leak", leaking),
		logx.Any("sealed_panic", ps),
		logx.Any("opaque_unreg", unregOpaque),
	)

	raw := buf.String()
	assertNoLeaks(t, "logs", raw, regC, patC, unregC)
	if calls.total() != 0 {
		t.Fatalf("opaque/stateful methods called %d times, want 0", calls.total())
	}
	if atomic.LoadInt32(&leakCalls) != 1 {
		t.Fatalf("leakingSealed Redact calls = %d, want 1", leakCalls)
	}
	if atomic.LoadInt32(&panicCalls) != 1 {
		t.Fatalf("panicSealed Redact calls = %d, want 1", panicCalls)
	}
	recs := parseCanaryLogLines(t, raw)
	if len(recs) != 1 {
		t.Fatalf("got %d log records, want 1", len(recs))
	}
	rec := recs[0]
	if !strings.Contains(rec.Msg, "[REDACTED:SECRET]") || !strings.Contains(rec.Msg, "[REDACTED:PATTERN:canary_token]") {
		t.Fatalf("message not scrubbed as expected: %q", rec.Msg)
	}
	wantAttrs := map[string]string{
		"note":          "note [REDACTED:SECRET]",
		"flag":          "true",
		"n":             "-3",
		"u":             "4",
		"f":             "1.25",
		"ts":            "2026-12-16T12:00:00Z",
		"d":             "1s",
		"any_value":     "[REDACTED:SECRET]",
		"pattern_value": "[REDACTED:PATTERN:canary_token]",
		"opaque":        expectedPlaceholder(opaque),
		"err_stateful":  expectedPlaceholder(se),
		"sealed_leak":   "leaked [REDACTED:SECRET]",
		"sealed_panic":  "[REDACTED:RedactPanic]",
		"opaque_unreg":  expectedPlaceholder(unregOpaque),
	}
	for k, want := range wantAttrs {
		if rec.Attrs[k] != want {
			t.Errorf("attr %q = %q, want %q", k, rec.Attrs[k], want)
		}
	}
}

func TestT030LogxSensitiveKeyTotalityCanary(t *testing.T) {
	reg := redaction.New()
	c := NewRegistered("sensitive")
	if err := Register(reg, c); err != nil {
		t.Fatalf("Register: %v", err)
	}
	keys := []string{"password", "token", "authorization", "api_key", "secret", "cookie", "private_key"}

	calls := &callCounters{}
	var sealedCalls int32
	sealed := leakingSealed{calls: &sealedCalls, out: c.Value}
	se := &statefulError{canary: c.Value, calls: calls}
	opaque := opaqueStruct{Exported: c.Value, hidden: c.Value, canary: c.Value, calls: calls}

	var buf bytes.Buffer
	l := canaryLogger(t, &buf, reg)
	attrs := []logx.Attr{
		logx.String("password", c.Value),
		logx.Any("token", sealed),
		logx.Err("authorization", se),
		logx.Any("api_key", opaque),
		logx.Any("secret", map[string]string{"password": c.Value}),
		logx.String("cookie", "cookie "+c.Value),
		logx.Any("private_key", []string{c.Value}),
		logx.Bool("flag", true),
	}
	l.Warn("sensitive keys", attrs...)

	raw := buf.String()
	assertNoLeaks(t, "logs", raw, c)
	if calls.total() != 0 {
		t.Fatalf("sensitive-key values called opaque/error methods %d times, want 0", calls.total())
	}
	if atomic.LoadInt32(&sealedCalls) != 0 {
		t.Fatalf("sensitive-key sealed Redact called %d times, want 0", sealedCalls)
	}
	recs := parseCanaryLogLines(t, raw)
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
	for _, k := range keys {
		if recs[0].Attrs[k] != "[REDACTED:SensitiveKey]" {
			t.Errorf("sensitive attr %q = %q, want [REDACTED:SensitiveKey]", k, recs[0].Attrs[k])
		}
	}
	if recs[0].Attrs["flag"] != "true" {
		t.Errorf("non-sensitive attr changed: %q", recs[0].Attrs["flag"])
	}
	if !strings.Contains(raw, `"password":"[REDACTED:SensitiveKey]"`) {
		t.Fatalf("exact sensitive key not preserved in valid JSON: %s", raw)
	}
}

func TestT030LogxNoNestingAndEdgeCases(t *testing.T) {
	reg := redaction.New()
	c := NewRegistered("edge")
	if err := Register(reg, c); err != nil {
		t.Fatalf("Register: %v", err)
	}

	t.Run("no-nesting", func(t *testing.T) {
		var buf bytes.Buffer
		l := canaryLogger(t, &buf, reg)
		opaque := opaqueStruct{Exported: c.Value, hidden: c.Value, canary: c.Value, calls: &callCounters{}}
		l.Info("nested",
			logx.Any("slice", []any{map[string]any{"password": c.Value}}),
			logx.Any("attr", logx.String("inner", c.Value)),
			logx.Any("map", map[string]string{"k": c.Value}),
			logx.Any("struct", opaque),
		)
		raw := buf.String()
		assertNoLeaks(t, "logs", raw, c)
		recs := parseCanaryLogLines(t, raw)
		if len(recs) != 1 {
			t.Fatalf("got %d records, want 1", len(recs))
		}
		attrs := recs[0].Attrs
		if len(attrs) != 4 {
			t.Fatalf("attrs count = %d, want 4 (%v)", len(attrs), attrs)
		}
		if !strings.HasPrefix(attrs["slice"], "[REDACTED:[") {
			t.Errorf("slice attr = %q", attrs["slice"])
		}
		if attrs["attr"] != "[REDACTED:logx.Attr]" {
			t.Errorf("nested Attr = %q, want [REDACTED:logx.Attr]", attrs["attr"])
		}
		if !strings.HasPrefix(attrs["map"], "[REDACTED:map[") {
			t.Errorf("map attr = %q", attrs["map"])
		}
		if attrs["struct"] != expectedPlaceholder(opaque) {
			t.Errorf("struct attr = %q", attrs["struct"])
		}
	})

	t.Run("duplicate-and-invalid-keys", func(t *testing.T) {
		var buf bytes.Buffer
		l := canaryLogger(t, &buf, reg)
		l.Info("dup", logx.String("note", "one"), logx.String("note", "two"))
		l.Info("invalid", logx.String("Bad-Key", c.Value), logx.Attr{}, logx.String("logx_custom", "v"))
		recs := parseCanaryLogLines(t, buf.String())
		if len(recs) != 2 {
			t.Fatalf("got %d records, want 2", len(recs))
		}
		if recs[0].Attrs["note"] != "one" || recs[0].Attrs["logx_error"] != "[REDACTED:DuplicateKey]" {
			t.Errorf("duplicate key record attrs = %v", recs[0].Attrs)
		}
		if recs[1].Attrs["logx_error"] != "[REDACTED:KeyInvalid]" {
			t.Errorf("invalid key record attrs = %v", recs[1].Attrs)
		}
		if _, ok := recs[1].Attrs["Bad-Key"]; ok {
			t.Error("invalid key echoed")
		}
		if strings.Contains(buf.String(), "Bad-Key") || strings.Contains(buf.String(), "logx_custom") {
			t.Fatalf("invalid/reserved key name echoed: %s", buf.String())
		}
		assertNoLeaks(t, "logs", buf.String(), c)
	})

	t.Run("bounds-utf8-floats", func(t *testing.T) {
		var buf bytes.Buffer
		l := canaryLogger(t, &buf, reg)
		l.Info("floats", logx.Float("f64", nonFinite(0)), logx.Float("nan", nonFinite(1)), logx.Float("pinf", nonFinite(2)), logx.Float("ninf", nonFinite(3)))
		l.Info("\xff\xfe", logx.String("note", "\xff"+c.Value))
		l.Info(strings.Repeat("m", redaction.MaxValueBytes+1) + c.Value)
		l.Info("too many", tooManyAttrs(reg)...)
		raw := buf.String()
		assertNoLeaks(t, "logs", raw, c)
		recs := parseCanaryLogLines(t, raw)
		if len(recs) != 4 {
			t.Fatalf("got %d records, want 4", len(recs))
		}
		if recs[0].Attrs["f64"] != "0" || recs[0].Attrs["nan"] != "NaN" || recs[0].Attrs["pinf"] != "+Inf" || recs[0].Attrs["ninf"] != "-Inf" {
			t.Errorf("float attrs = %v", recs[0].Attrs)
		}
		if recs[1].Msg != "[REDACTED:InvalidUTF8]" || recs[1].Attrs["note"] != "[REDACTED:InvalidUTF8]" {
			t.Errorf("invalid UTF-8 record = %+v", recs[1])
		}
		if recs[2].Msg != "[REDACTED:Oversize]" {
			t.Errorf("oversize msg record = %+v", recs[2])
		}
		if recs[3].Msg != "[REDACTED:Oversize]" || len(recs[3].Attrs) != 0 {
			t.Errorf("too many attrs record = %+v", recs[3])
		}
	})

	t.Run("nil-logger-discard-invalid-level-writer-error", func(t *testing.T) {
		var nilL *logx.Logger
		nilL.Info("x", logx.String("a", "b"))
		if logx.Discard() == nil {
			t.Fatal("Discard returned nil")
		}
		if _, err := logx.New(&bytes.Buffer{}, logx.Options{Level: logx.Level(99)}); err == nil {
			t.Fatal("logx.New accepted invalid Level")
		}
		var buf bytes.Buffer
		l, err := logx.New(&errWriter{}, logx.Options{Registry: reg, Now: canaryNow})
		if err != nil {
			t.Fatalf("logx.New: %v", err)
		}
		l.Info("drop " + c.Value)
		if buf.Len() != 0 {
			t.Fatal("unexpected output")
		}
		// Short writer also drops silently.
		l2, err := logx.New(shortWriter{}, logx.Options{Registry: reg, Now: canaryNow})
		if err != nil {
			t.Fatalf("logx.New short: %v", err)
		}
		l2.Error("drop " + c.Value)
	})
}

func nonFinite(kind int) float64 {
	var zero float64
	switch kind {
	case 1:
		return zero / zero
	case 2:
		return 1 / zero
	case 3:
		return -1 / zero
	default:
		return 0
	}
}

func tooManyAttrs(reg *redaction.Registry) []logx.Attr {
	_ = reg
	attrs := make([]logx.Attr, 0, 33)
	for i := 0; i < 33; i++ {
		attrs = append(attrs, logx.Int("n", int64(i)))
	}
	return attrs
}

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) / 2, nil }

func TestT030LogxStdLoggerAndPanicPaths(t *testing.T) {
	reg := redaction.New()
	regC := NewRegistered("std")
	patC := NewPatterned("stdpat")
	if err := Register(reg, regC); err != nil {
		t.Fatalf("Register: %v", err)
	}

	t.Run("stdlogger", func(t *testing.T) {
		var buf bytes.Buffer
		l := canaryLogger(t, &buf, reg)
		sl := l.StdLogger()
		if sl == nil {
			t.Fatal("StdLogger returned nil")
		}
		sl.Print("std canary " + regC.Value + " pattern " + patC.Value)
		if _, err := sl.Writer().Write([]byte("direct " + regC.Value + "\r\n")); err != nil {
			t.Fatalf("adapter Write: %v", err)
		}
		raw := buf.String()
		assertNoLeaks(t, "logs", raw, regC, patC)
		recs := parseCanaryLogLines(t, raw)
		if len(recs) != 2 || recs[0].Level != "error" || recs[1].Level != "error" {
			t.Fatalf("StdLogger records = %+v", recs)
		}
		if !strings.Contains(recs[0].Msg, "[REDACTED:SECRET]") || !strings.Contains(recs[0].Msg, "[REDACTED:PATTERN:canary_token]") {
			t.Errorf("StdLogger message not scrubbed: %q", recs[0].Msg)
		}
		if recs[1].Msg != "direct [REDACTED:SECRET]" {
			t.Errorf("StdLogger direct message = %q", recs[1].Msg)
		}

		var nilL *logx.Logger
		nilSL := nilL.StdLogger()
		if nilSL == nil {
			t.Fatal("nil Logger StdLogger returned nil")
		}
		nilSL.Print("safe no-op")
	})

	t.Run("clock-panic-drops-without-leak", func(t *testing.T) {
		var buf bytes.Buffer
		l, err := logx.New(&buf, logx.Options{
			Registry: reg,
			Now:      func() time.Time { panic("clock panic " + regC.Value) },
		})
		if err != nil {
			t.Fatalf("logx.New: %v", err)
		}
		l.Info("x", logx.String("a", "b"))
		assertNoLeaks(t, "logs", buf.String(), regC)
	})

	t.Run("writer-panic-unlocks-and-no-leak", func(t *testing.T) {
		var buf bytes.Buffer
		pw := &writeThenPanicWriter{buf: &buf, canary: regC.Value}
		l, err := logx.New(pw, logx.Options{Registry: reg, Now: canaryNow})
		if err != nil {
			t.Fatalf("logx.New: %v", err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			l.Info("first " + regC.Value)
			l.Info("second " + regC.Value)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("writer panic left the logger mutex locked/deadlocked")
		}
		if atomic.LoadInt32(&pw.calls) < 2 {
			t.Fatalf("writer calls = %d, want at least 2", pw.calls)
		}
		assertNoLeaks(t, "logs", buf.String(), regC)
		for _, line := range strings.Split(strings.TrimRight(buf.String(), "\n"), "\n") {
			if line != "" && !json.Valid([]byte(line)) {
				t.Fatalf("panic-writer output line is not valid JSON: %q", line)
			}
		}
	})
}

type writeThenPanicWriter struct {
	buf    *bytes.Buffer
	canary string
	calls  int32
}

func (w *writeThenPanicWriter) Write(p []byte) (int, error) {
	atomic.AddInt32(&w.calls, 1)
	_, _ = w.buf.Write(p)
	panic("writer panic " + w.canary)
}

func TestT030LogxPlaceholderSpoofAndJSONIdempotence(t *testing.T) {
	reg := redaction.New()
	c := NewRegistered("spoof")
	patC := NewPatterned("spoofpat")
	if err := Register(reg, c); err != nil {
		t.Fatalf("Register: %v", err)
	}
	vectors := []string{
		"[REDACTED:x] " + c.Value,
		"[REDACTED:" + c.Value + "]",
		"[REDACTED:outer [REDACTED:inner " + c.Value + "]]",
		"[REDACTED:unclosed " + c.Value,
		`{"password":"` + c.Value + `"}`,
		`"[REDACTED:x] {\"api_key\":\"` + c.Value + `\"}"`,
		"[[REDACTED:[[REDACTED:" + c.Value + "]]]]",
	}
	for i, vec := range vectors {
		var buf bytes.Buffer
		l := canaryLogger(t, &buf, reg)
		l.Info("spoof "+vec+" "+patC.Value, logx.String("note", vec), logx.Any("nested", []string{vec}))
		raw := buf.String()
		assertNoLeaks(t, "logs", raw, c, patC)
		recs := parseCanaryLogLines(t, raw)
		if len(recs) != 1 {
			t.Fatalf("vector %d: got %d records, want 1", i, len(recs))
		}
		line := strings.TrimRight(raw, "\n")
		if again := reg.ScrubJSONLine(line); again != line {
			t.Fatalf("vector %d: emitted line not ScrubJSONLine-idempotent", i)
		}
		if scrubbed := reg.Scrub(reg.Scrub(recs[0].Msg)); scrubbed != reg.Scrub(recs[0].Msg) {
			t.Fatalf("vector %d: message not idempotent", i)
		}
	}

	// Exact sensitive-key attr remains [REDACTED:SensitiveKey] in valid JSON.
	var buf bytes.Buffer
	l := canaryLogger(t, &buf, reg)
	l.Info("sensitive", logx.String("password", c.Value))
	raw := buf.String()
	assertNoLeaks(t, "logs", raw, c)
	if !strings.Contains(raw, `"password":"[REDACTED:SensitiveKey]"`) {
		t.Fatalf("sensitive-key token missing/corrupted: %s", raw)
	}
	recs := parseCanaryLogLines(t, raw)
	if len(recs) != 1 || recs[0].Attrs["password"] != "[REDACTED:SensitiveKey]" {
		t.Fatalf("sensitive record = %+v", recs)
	}
	if again := reg.ScrubJSONLine(strings.TrimRight(raw, "\n")); again != strings.TrimRight(raw, "\n") {
		t.Fatal("sensitive-key line not idempotent")
	}
}

func TestT034LogxJSONSyntaxSecretVectors(t *testing.T) {
	secrets := []string{
		`","level":"info`,
		`hello","attrs":{`,
		`note":"VALUE`,
		`VALUE"}}`,
	}
	for i, secret := range secrets {
		reg := redaction.New()
		if err := reg.RegisterSecretString(secret); err != nil {
			t.Fatalf("vector %d: RegisterSecretString: %v", i, err)
		}
		var buf bytes.Buffer
		l := canaryLogger(t, &buf, reg)
		l.Info("hello", logx.String("note", "VALUE"))
		raw := buf.String()
		sc := Canary{Label: "json-syntax-secret", Value: secret, Kind: KindRegistered}
		if leaks := ScanText("logs", raw, sc); len(leaks) > 0 {
			t.Fatalf("vector %d: logx leaked JSON-syntax secret: %v (raw=%q)", i, leaks, raw)
		}
		for _, line := range strings.Split(strings.TrimRight(raw, "\n"), "\n") {
			if line == "" {
				continue
			}
			if !json.Valid([]byte(line)) {
				t.Fatalf("vector %d: invalid JSON line: %q", i, line)
			}
			if again := reg.ScrubJSONLine(line); again != line {
				t.Fatalf("vector %d: emitted line not idempotent under ScrubJSONLine", i)
			}
			parseCanaryLogLines(t, line)
		}
	}

	// JSON-escaped literal secret: raw message a"b encoded as a\"b in JSON.
	t.Run("json-escaped-literal", func(t *testing.T) {
		const secret = `a\"b`
		reg := redaction.New()
		if err := reg.RegisterSecretString(secret); err != nil {
			t.Fatalf("RegisterSecretString: %v", err)
		}
		var buf bytes.Buffer
		l := canaryLogger(t, &buf, reg)
		l.Info(`a"b`)
		raw := buf.String()
		sc := Canary{Label: "json-escaped-secret", Value: secret, Kind: KindRegistered}
		if leaks := ScanText("logs", raw, sc); len(leaks) > 0 {
			t.Fatalf("logx leaked JSON-escaped secret: %v (raw=%q)", leaks, raw)
		}
		recs := parseCanaryLogLines(t, raw)
		if len(recs) != 1 || recs[0].Msg != "[REDACTED:SECRET]" {
			t.Fatalf("json-escaped record = %+v (raw=%q)", recs, raw)
		}
	})
}

func TestT030LogxUnregisteredMessageInterpolationNonGuarantee(t *testing.T) {
	// Negative control documenting the item 5 / §4
	// non-guarantee: an unregistered, non-pattern canary interpolated into an
	// allowlisted logx message is NOT guaranteed to be removed. This test
	// asserts the harness detects it; it does not claim protection.
	reg := redaction.New()
	unreg := NewUnregistered("msgna")
	var buf bytes.Buffer
	l := canaryLogger(t, &buf, reg)
	l.Info("interpolated " + unreg.Value)
	raw := buf.String()
	parseCanaryLogLines(t, raw)
	leaks := ScanText("logs", raw, unreg)
	if len(leaks) == 0 {
		t.Fatal("expected negative control leak (unregistered message interpolation is a documented non-guarantee)")
	}
}
