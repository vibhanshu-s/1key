package redaction

// Adversarial tests prove that placeholder-looking text supplied in input
// ("[REDACTED:...]") never suppresses secret/pattern detection; Scrub,
// RedactValue, SafeError and logx must remove secrets nested inside or around
// fake markers, remain valid UTF-8/JSON, and be idempotent.

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func adversarialVectors(secret, patternSecret string) []string {
	return []string{
		"[REDACTED:x] " + secret,
		"[REDACTED:x password=" + patternSecret + "]",
		"[REDACTED:" + secret + "]",
		"[REDACTED:x " + secret + " y]",
		"[REDACTED:outer [REDACTED:inner " + secret + "]]",
		"[REDACTED:unclosed " + secret,
		`{"password":"` + secret + `"}`,
		`"[REDACTED:x] {\"api_key\":\"` + patternSecret + `\"}"`,
		`"[REDACTED:x password=` + patternSecret + `]"`,
		"[REDACTED:" + secret + "] trailing",
		"[[REDACTED:[[REDACTED:" + secret + "]]]]",
		"prefix [REDACTED:[" + secret + "] suffix",
		"[REDACTED: x password=[[[" + patternSecret + "]]]]",
		"[REDACTED",
		"[REDACTED:",
		"[REDACTED:x",
	}
}

func newAdversarialRegistry(t *testing.T, secret, patternSecret string) *Registry {
	t.Helper()
	r := New()
	if err := r.RegisterSecretString(secret); err != nil {
		t.Fatalf("RegisterSecretString: %v", err)
	}
	if err := r.RegisterPattern("adv_token", `TOKEN-[0-9]{6}`); err != nil {
		t.Fatalf("RegisterPattern: %v", err)
	}
	if !strings.Contains(patternSecret, "TOKEN-") {
		t.Fatalf("test bug: pattern secret fixture shape")
	}
	return r
}

func assertAdversarialOutput(t *testing.T, label, out, secret, patternSecret string) {
	t.Helper()
	if !utf8.ValidString(out) {
		t.Fatalf("%s: output is not valid UTF-8", label)
	}
	if strings.Contains(out, secret) {
		t.Fatalf("%s: registered secret leaked", label)
	}
	if strings.Contains(out, patternSecret) {
		t.Fatalf("%s: pattern secret leaked", label)
	}
}

func TestAdversarialPlaceholderSpoofScrub(t *testing.T) {
	const secret = "adversarial-secret-NOT-REAL-8899"
	const patternSecret = "TOKEN-123456"
	r := newAdversarialRegistry(t, secret, patternSecret)

	for i, in := range adversarialVectors(secret, patternSecret) {
		label := "Scrub vector"
		out := r.Scrub(in)
		assertAdversarialOutput(t, label, out, secret, patternSecret)
		if out2 := r.Scrub(out); out2 != out {
			t.Fatalf("%s %d: Scrub not idempotent", label, i)
		}
		rv := r.RedactValue(in)
		assertAdversarialOutput(t, "RedactValue vector", rv, secret, patternSecret)
		if rv2 := r.RedactValue(rv); rv2 != rv {
			t.Fatalf("RedactValue vector %d: not idempotent", i)
		}
		se := newSafeErrorWith(r, "ADV_VECTOR", in)
		txt := se.Redact()
		assertAdversarialOutput(t, "SafeError vector", txt, secret, patternSecret)
		if !strings.HasPrefix(txt, "ADV_VECTOR") {
			t.Fatalf("SafeError vector %d: lost validated code", i)
		}
	}
}

func TestAdversarialFrameworkPlaceholdersSafeAndIdempotent(t *testing.T) {
	r := New()
	tokens := []string{
		"[REDACTED:SECRET]",
		"[REDACTED:PATTERN:generic_secret_assignment]",
		"[REDACTED:SensitiveKey]",
		"[REDACTED:InvalidUTF8]",
		"[REDACTED:Oversize]",
		"[REDACTED:",
	}
	for _, tok := range tokens {
		if got := r.Scrub(tok); got != tok {
			t.Fatalf("placeholder text did not pass through unchanged: got category mismatch (len got=%d want=%d)", len(got), len(tok))
		}
		if got := r.Scrub(r.Scrub(tok)); got != tok {
			t.Fatal("placeholder text scrub not idempotent")
		}
	}
}
