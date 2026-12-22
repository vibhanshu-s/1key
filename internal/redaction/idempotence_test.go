package redaction

// Idempotence, registration-constraint and token-safety tests. Fixtures are
// fake, clearly non-production values; failure messages never print fixture
// secret values.

import (
	"strings"
	"testing"
)

const sentinelIdempotenceToken = "[REDACTED:Idempotence]"

func TestScrubIdempotencePasswordSecretT034(t *testing.T) {
	r := New()
	if err := r.RegisterSecretString("xy"); err != nil {
		t.Fatalf("RegisterSecretString(short secret) = %v, want nil", err)
	}
	out := r.Scrub("password:xy")
	if strings.Contains(out, "xy") {
		t.Fatal("Scrub leaked registered secret")
	}
	out2 := r.Scrub(out)
	if out2 != out {
		t.Fatalf("Scrub not idempotent: first=%q second=%q", out, out2)
	}
	want := "password:[REDACTED:SECRET]"
	if out != want {
		t.Fatalf("Scrub(password:xy) = %q, want %q", out, want)
	}
}

func TestScrubIdempotenceCustomPatternBoundaryFailClosed(t *testing.T) {
	// A short secret `]A` and a custom pattern `x` (token-safe) can create a
	// replacement token adjacent to `A`, forming a new match `]A`. The
	// stability verification must fail closed to [REDACTED:Idempotence].
	r := New()
	if err := r.RegisterSecretString("]A"); err != nil {
		t.Fatalf("RegisterSecretString(]A) = %v, want nil", err)
	}
	if err := r.RegisterPattern("p", `x`); err != nil {
		t.Fatalf("RegisterPattern(p, x) = %v, want nil", err)
	}
	out := r.Scrub("xA")
	if strings.Contains(out, "]A") {
		t.Fatalf("Scrub left a cross-boundary registered secret fragment in output")
	}
	if out != sentinelIdempotenceToken {
		t.Fatalf("Scrub(xA) = %q, want %q", out, sentinelIdempotenceToken)
	}
	if again := r.Scrub(out); again != out {
		t.Fatalf("Idempotence sentinel is not a fixed point: %q -> %q", out, again)
	}
}

func TestRegisterPatternRejectsReservedTokenMatchesT034(t *testing.T) {
	bad := []string{
		`REDACTED`,
		`[A-Z]+`,
		`.+`,
		`\[REDACTED.*`,
		`SECRET`,
		`Idempotence`,
	}
	for i, expr := range bad {
		r := New()
		if err := r.RegisterPattern("badpat", expr); err == nil {
			t.Errorf("case %d: RegisterPattern accepted reserved-token-matching pattern", i)
		} else if strings.Contains(err.Error(), expr) {
			t.Errorf("case %d: registration error echoed pattern text", i)
		}
	}
	// Existing pattern matching a newly registered pattern token is rejected.
	r := New()
	if err := r.RegisterPattern("tok", `TOKEN-[0-9]{4}`); err != nil {
		t.Fatalf("RegisterPattern(tok) = %v, want nil", err)
	}
	if err := r.RegisterPattern("TOKEN-1234", `zzz`); err == nil {
		// GetPattern names may not include TOKEN-1234? They may ([A-Za-z0-9_.-]),
		// but the existing pattern matches the new pattern token text
		// [REDACTED:PATTERN:TOKEN-1234].
		t.Error("RegisterPattern accepted a new pattern whose token is matched by an existing pattern")
	}
}

func TestRegisterSecretRejectsSubstringOfReservedToken(t *testing.T) {
	for _, secret := range []string{"SECRET", "REDACTED", "Sensitive", "Idempotence", "JSONInvalid"} {
		r := New()
		if err := r.RegisterSecretString(secret); err == nil {
			t.Errorf("RegisterSecretString accepted reserved-token substring (len=%d)", len(secret))
		} else if strings.Contains(err.Error(), secret) {
			t.Errorf("registration error echoed secret value")
		}
	}
	// Existing secret needle substring of a new pattern token is rejected.
	r := New()
	if err := r.RegisterSecretString("ab"); err != nil {
		t.Fatalf("RegisterSecretString(ab) = %v, want nil", err)
	}
	if err := r.RegisterPattern("abc", `zzz`); err == nil {
		t.Error("RegisterPattern accepted a pattern token containing an existing secret needle")
	}
}

func TestScrubReservedTokensAreFixedPoints(t *testing.T) {
	r := New()
	tokens := []string{
		"[REDACTED:nil]",
		"[REDACTED:InvalidUTF8]",
		"[REDACTED:Oversize]",
		"[REDACTED:FormatError]",
		"[REDACTED:SensitiveKey]",
		"[REDACTED:SECRET]",
		"[REDACTED:Unimplemented]",
		"[REDACTED:RedactPanic]",
		"[REDACTED:RedactOversize]",
		"[REDACTED:RedactInvalid]",
		"[REDACTED:LogError]",
		"[REDACTED:KeyInvalid]",
		"[REDACTED:DuplicateKey]",
		"[REDACTED:slog.group]",
		"[REDACTED:JSONInvalid]",
		"[REDACTED:Idempotence]",
		"[REDACTED:PATTERN:generic_secret_assignment]",
	}
	for _, tok := range tokens {
		if got := r.Scrub(tok); got != tok {
			t.Errorf("reserved token not a fixed point (len got=%d want=%d)", len(got), len(tok))
		}
		if got := r.Scrub(r.Scrub(tok)); got != tok {
			t.Errorf("reserved token scrub not idempotent (len got=%d want=%d)", len(got), len(tok))
		}
	}
}
