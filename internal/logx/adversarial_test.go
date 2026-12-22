package logx

// Adversarial tests through logx message, attr and final-line scrub paths:
// attacker-supplied placeholder-looking text must not suppress scrubbing,
// lines must remain valid JSON/UTF-8, exact sensitive keys must render
// [REDACTED:SensitiveKey] without dropping records, and messages must be
// preserved when no secret is present.

import (
	"bytes"
	"strings"
	"testing"

	"1api.local/core/internal/redaction"
)

func newLogxAdversarialLogger(t *testing.T, buf *bytes.Buffer, secret, patternSecret string) (*Logger, *redaction.Registry) {
	t.Helper()
	reg := redaction.New()
	if err := reg.RegisterSecretString(secret); err != nil {
		t.Fatalf("RegisterSecretString: %v", err)
	}
	if err := reg.RegisterPattern("adv_token", `TOKEN-[0-9]{6}`); err != nil {
		t.Fatalf("RegisterPattern: %v", err)
	}
	l, err := New(buf, Options{Level: LevelDebug, Registry: reg, Now: fixedNow})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_ = patternSecret
	return l, reg
}

func TestLogxAdversarialPlaceholderSpoofMessageAndAttrs(t *testing.T) {
	const secret = "logx-adv-secret-NOT-REAL-9911"
	const patternSecret = "TOKEN-654321"
	vectors := []string{
		"[REDACTED:x] " + secret,
		"[REDACTED:x password=" + patternSecret + "]",
		"[REDACTED:" + secret + "]",
		"[REDACTED:x " + secret + " y]",
		"[REDACTED:outer [REDACTED:inner " + secret + "]]",
		"[REDACTED:unclosed " + secret,
		`{"password":"` + secret + `"}`,
		`"[REDACTED:x] {\"api_key\":\"` + patternSecret + `\"}"`,
		`"[REDACTED:x password=` + patternSecret + `]"`,
		"[[REDACTED:[[REDACTED:" + secret + "]]]]",
		"[REDACTED: x password=[[[" + patternSecret + "]]]]",
		"[REDACTED",
		"[REDACTED:",
		"[REDACTED:x",
	}
	for i, vector := range vectors {
		var buf bytes.Buffer
		l, _ := newLogxAdversarialLogger(t, &buf, secret, patternSecret)
		l.Info("spoof "+vector, String("note", vector), Any("nested", []string{vector}))
		recs := parseLines(t, &buf)
		if len(recs) != 1 {
			t.Fatalf("vector %d: got %d records, want 1", i, len(recs))
		}
		raw := buf.String()
		if strings.Contains(raw, secret) {
			t.Fatalf("vector %d: registered secret leaked in log line", i)
		}
		if strings.Contains(raw, patternSecret) {
			t.Fatalf("vector %d: pattern secret leaked in log line", i)
		}
		if recs[0].Msg == "[REDACTED:LogError]" || recs[0].Msg == "[REDACTED:Oversize]" {
			t.Fatalf("vector %d: record was dropped to fallback: msg=%q", i, recs[0].Msg)
		}
		if len(recs[0].Attrs) == 0 {
			t.Fatalf("vector %d: attrs missing", i)
		}
	}
}

func TestLogxExactSensitiveKeysAndSafeMessagePreservedWithSpoofInput(t *testing.T) {
	const secret = "logx-exact-secret-NOT-REAL-1212"
	keys := []string{"password", "token", "authorization", "api_key", "secret", "cookie", "private_key"}
	var buf bytes.Buffer
	l, _ := newLogxAdversarialLogger(t, &buf, secret, "TOKEN-999999")
	// Message contains placeholder-looking text and sensitive words without a
	// secret; it must be preserved (no secret present).
	msg := "[REDACTED:x] exact message preserved"
	attrs := make([]Attr, 0, len(keys)+1)
	for _, k := range keys {
		attrs = append(attrs, String(k, secret))
	}
	attrs = append(attrs, String("note", "[REDACTED:x] plain text preserved"))
	l.Info(msg, attrs...)
	recs := parseLines(t, &buf)
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
	rec := recs[0]
	if rec.Msg != msg {
		t.Fatalf("message not preserved: got %q", rec.Msg)
	}
	for _, k := range keys {
		if rec.Attrs[k] != "[REDACTED:SensitiveKey]" {
			t.Errorf("attr %q = %q, want [REDACTED:SensitiveKey]", k, rec.Attrs[k])
		}
	}
	if rec.Attrs["note"] != "[REDACTED:x] plain text preserved" {
		t.Fatalf("non-sensitive attr not preserved: %q", rec.Attrs["note"])
	}
	if strings.Contains(buf.String(), secret) {
		t.Fatal("secret leaked with exact sensitive keys")
	}
}
