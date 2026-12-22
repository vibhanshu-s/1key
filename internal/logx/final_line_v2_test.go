package logx

// Final-line scrub v2 regression tests: complete-line JSON-aware scrubbing
// after serialization must catch registered secrets that only exist across
// serialized value/key/syntax boundaries or after JSON escaping.

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"1api.local/core/internal/redaction"
)

func TestLogxFinalLineV2T031BoundaryLeaks(t *testing.T) {
	cases := []struct {
		name      string
		secret    string
		msg       string
		attrKey   string
		attrValue string
	}{
		{"level boundary", `","level":"info`, "hello", "note", "VALUE"},
		{"msg syntax boundary", `hello","attrs":{`, "hello", "note", "VALUE"},
		{"key value boundary", `note":"VALUE`, "hello", "note", "VALUE"},
		{"record tail boundary", `VALUE"}}`, "hello", "note", "VALUE"},
		{"escaped secret in value", `a\"b`, `a"b`, "note", "VALUE"},
		{"escape boundary", `\u003e","`, `>`, "note", "VALUE"},
		{"time level boundary", `2026-12-16T10:11:12.123456789Z","level":"info`, "hello", "note", "VALUE"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reg := redaction.New()
			if err := reg.RegisterSecretString(tc.secret); err != nil {
				t.Fatalf("RegisterSecretString: %v", err)
			}
			var buf bytes.Buffer
			l, err := New(&buf, Options{Level: LevelDebug, Registry: reg, Now: fixedNow})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			l.Info(tc.msg, String(tc.attrKey, tc.attrValue))
			raw := buf.String()
			if strings.Contains(raw, tc.secret) {
				t.Fatal("registered secret leaked in final log line")
			}
			if raw == "" {
				return // fail-closed silent drop: fallback itself was affected
			}
			if strings.Count(strings.TrimRight(raw, "\n"), "\n") != 0 {
				t.Fatalf("expected exactly one log line, got %d", strings.Count(strings.TrimRight(raw, "\n"), "\n")+1)
			}
			if !json.Valid([]byte(strings.TrimRight(raw, "\n"))) {
				t.Fatalf("log line is not valid JSON (len=%d)", len(raw))
			}
			recs := parseLines(t, &buf)
			if len(recs) != 1 {
				t.Fatalf("got %d records, want 1", len(recs))
			}
			rec := recs[0]
			if rec.Msg != "[REDACTED:LogError]" && rec.Msg != "[REDACTED:Oversize]" {
				// Preserved record: secret must be scrubbed everywhere.
				if strings.Contains(rec.Msg, tc.secret) || strings.Contains(rec.Attrs[tc.attrKey], tc.secret) {
					t.Fatal("secret leaked in preserved record fields")
				}
			}
		})
	}
}

func TestLogxFinalLineV2StructuralSyntaxSecretFailsClosed(t *testing.T) {
	// A structural-punctuation secret matches the serialized line (and the
	// fixed fallback line); every affected record must fail closed: either a
	// fixed fallback record or silent drop, never raw/invalid output.
	for _, secret := range []string{`{"`, `":"`} {
		reg := redaction.New()
		if err := reg.RegisterSecretString(secret); err != nil {
			t.Fatalf("RegisterSecretString: %v", err)
		}
		var buf bytes.Buffer
		l, err := New(&buf, Options{Level: LevelDebug, Registry: reg, Now: fixedNow})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		l.Info("hello", String("note", "VALUE"))
		raw := buf.String()
		if strings.Contains(raw, secret) {
			t.Fatal("structural syntax secret leaked in output")
		}
		trimmed := strings.TrimRight(raw, "\n")
		if trimmed == "" {
			continue // fail-closed drop: fallback itself was affected
		}
		if !json.Valid([]byte(trimmed)) {
			t.Fatal("emitted line is not valid JSON")
		}
		recs := parseLines(t, &buf)
		if len(recs) != 1 {
			t.Fatalf("got %d records, want 1", len(recs))
		}
		if recs[0].Msg != "[REDACTED:LogError]" && recs[0].Msg != "[REDACTED:Oversize]" {
			t.Fatalf("structural secret did not fail closed: msg=%q attrs=%v", recs[0].Msg, recs[0].Attrs)
		}
		if len(recs[0].Attrs) != 0 {
			t.Fatalf("fallback record must have empty attrs, got %v", recs[0].Attrs)
		}
	}
}

func TestLogxFinalLineV2SensitiveKeyTokenSafe(t *testing.T) {
	// Exact sensitive-key attributes render "[REDACTED:SensitiveKey]" in valid
	// JSON; built-in patterns must not rewrite the token.
	reg := redaction.New()
	if err := reg.RegisterSecretString("some-other-secret-NOT-REAL-5656"); err != nil {
		t.Fatalf("RegisterSecretString: %v", err)
	}
	var buf bytes.Buffer
	l, err := New(&buf, Options{Level: LevelDebug, Registry: reg, Now: fixedNow})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	keys := []string{"password", "token", "authorization", "api_key", "secret", "cookie", "private_key"}
	attrs := make([]Attr, 0, len(keys))
	for _, k := range keys {
		attrs = append(attrs, String(k, "sensitive-value-NOT-REAL-7878"))
	}
	l.Info("exact sensitive keys", attrs...)
	recs := parseLines(t, &buf)
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
	rec := recs[0]
	if rec.Msg != "exact sensitive keys" {
		t.Fatalf("message not preserved: %q", rec.Msg)
	}
	for _, k := range keys {
		if rec.Attrs[k] != "[REDACTED:SensitiveKey]" {
			t.Errorf("attr %q = %q, want [REDACTED:SensitiveKey]", k, rec.Attrs[k])
		}
	}
	line := strings.TrimRight(buf.String(), "\n")
	if again := reg.ScrubJSONLine(line); again != line {
		t.Fatal("emitted sensitive-key line is not a ScrubJSONLine fixed point")
	}
}

func TestLogxFinalLineV2EncodedSecretScrubbed(t *testing.T) {
	secret := "logx-encoded-secret-NOT-REAL-99"
	raw := []byte(secret)
	encodings := map[string]string{
		"raw":       secret,
		"base64":    base64.StdEncoding.EncodeToString(raw),
		"base64url": base64.RawURLEncoding.EncodeToString(raw),
		"hex":       hex.EncodeToString(raw),
		"hex-upper": strings.ToUpper(hex.EncodeToString(raw)),
		"url":       logxPercentEncode(secret, false),
	}
	for name, enc := range encodings {
		reg := redaction.New()
		if err := reg.RegisterSecretString(secret); err != nil {
			t.Fatalf("%s: RegisterSecretString: %v", name, err)
		}
		var buf bytes.Buffer
		l, err := New(&buf, Options{Level: LevelDebug, Registry: reg, Now: fixedNow})
		if err != nil {
			t.Fatalf("%s: New: %v", name, err)
		}
		l.Info("value "+enc, String("note", enc))
		rawLine := buf.String()
		if strings.Contains(rawLine, enc) {
			t.Errorf("%s: encoded secret leaked in log line", name)
		}
		recs := parseLines(t, &buf)
		if len(recs) != 1 {
			t.Fatalf("%s: got %d records, want 1", name, len(recs))
		}
		if recs[0].Msg != "value [REDACTED:SECRET]" {
			t.Errorf("%s: msg = %q, want scrubbed token", name, recs[0].Msg)
		}
		if recs[0].Attrs["note"] != "[REDACTED:SECRET]" {
			t.Errorf("%s: note attr = %q, want scrubbed token", name, recs[0].Attrs["note"])
		}
		line := strings.TrimRight(rawLine, "\n")
		if again := reg.ScrubJSONLine(line); again != line {
			t.Errorf("%s: emitted line not a ScrubJSONLine fixed point", name)
		}
	}
}

func TestLogxFinalLineV2QuotedSecretInsideValue(t *testing.T) {
	secret := `say "hi" \ now`
	reg := redaction.New()
	if err := reg.RegisterSecretString(secret); err != nil {
		t.Fatalf("RegisterSecretString: %v", err)
	}
	var buf bytes.Buffer
	l, err := New(&buf, Options{Level: LevelDebug, Registry: reg, Now: fixedNow})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	l.Info("prefix "+secret+" suffix", String("note", secret))
	raw := buf.String()
	if strings.Contains(raw, secret) {
		t.Fatal("quoted secret leaked raw in line")
	}
	recs := parseLines(t, &buf)
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
	if recs[0].Msg != "prefix [REDACTED:SECRET] suffix" {
		t.Fatalf("msg = %q", recs[0].Msg)
	}
	if recs[0].Attrs["note"] != "[REDACTED:SECRET]" {
		t.Fatalf("note = %q", recs[0].Attrs["note"])
	}
	line := strings.TrimRight(raw, "\n")
	if again := reg.ScrubJSONLine(line); again != line {
		t.Fatal("emitted line not a ScrubJSONLine fixed point")
	}
}

func TestLogxFinalLineV2ShortSecretAndPatternIdempotent(t *testing.T) {
	reg := redaction.New()
	if err := reg.RegisterSecretString("xy"); err != nil {
		t.Fatalf("RegisterSecretString(xy): %v", err)
	}
	var buf bytes.Buffer
	l, err := New(&buf, Options{Level: LevelDebug, Registry: reg, Now: fixedNow})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	l.Info("password:xy", String("note", "password:abc"))
	recs := parseLines(t, &buf)
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
	if recs[0].Msg != "password:[REDACTED:SECRET]" {
		t.Fatalf("msg = %q, want %q", recs[0].Msg, "password:[REDACTED:SECRET]")
	}
	if recs[0].Attrs["note"] != "[REDACTED:PATTERN:generic_secret_assignment]" {
		t.Fatalf("note = %q, want pattern token", recs[0].Attrs["note"])
	}
	line := strings.TrimRight(buf.String(), "\n")
	if again := reg.ScrubJSONLine(line); again != line {
		t.Fatal("emitted line not a ScrubJSONLine fixed point")
	}
}
