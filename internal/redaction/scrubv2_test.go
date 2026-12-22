package redaction

// v2 scrub tests: RenderValue layer-1 separation, encoding-aware longest-first
// secret matching, overlap/raw-coordinate merge, token-safe built-ins, pinned
// bounds. Fixtures are fake, clearly non-production values.

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

func containsAnySecretNeedle(out string, r *Registry) bool {
	snap := r.load()
	for _, n := range snap.scanNeedles {
		if n != "" && strings.Contains(out, n) {
			return true
		}
	}
	return false
}

func TestRenderValueIsLayer1OnlyT034(t *testing.T) {
	r := New()
	secret := "render-secret-NOT-REAL-123456"
	if err := r.RegisterSecretString(secret); err != nil {
		t.Fatalf("RegisterSecretString: %v", err)
	}
	in := "before " + secret + " after"
	if got := r.RenderValue(in); got != in {
		t.Fatalf("RenderValue scrubbed input (got len=%d want len=%d)", len(got), len(in))
	}
	if got := r.RedactValue(in); got != "before [REDACTED:SECRET] after" {
		t.Fatalf("RedactValue = %q, want secret scrubbed", got)
	}
	if got := RenderValue(nil); got != "[REDACTED:nil]" {
		t.Fatalf("RenderValue(nil) = %q", got)
	}
	if got := r.RenderValue(string([]byte{0xff, 0xfe})); got != "[REDACTED:InvalidUTF8]" {
		t.Fatalf("RenderValue(invalid UTF-8) = %q", got)
	}
	if got := r.RenderValue(strings.Repeat("z", MaxValueBytes+1)); got != "[REDACTED:Oversize]" {
		t.Fatalf("RenderValue(oversize) = %q", got)
	}

	var calls int32
	sealed := &countingSealed{calls: &calls, out: "safe " + secret}
	if got := r.RenderValue(sealed); got != "safe "+secret {
		t.Fatal("RenderValue scrubbed sealed Redact() output (must be layer-1 only)")
	}
	if calls != 1 {
		t.Fatalf("Redact calls = %d, want 1", calls)
	}
	if got := r.RedactValue(sealed); got != "safe [REDACTED:SECRET]" {
		t.Fatal("RedactValue did not scrub sealed Redact() output")
	}
	if calls != 2 {
		t.Fatalf("Redact calls = %d, want 2", calls)
	}
}

func minimalJSONEscape(s string, upperHex bool, htmlSafe bool) string {
	var b strings.Builder
	hexDigits := "0123456789abcdef"
	if upperHex {
		hexDigits = "0123456789ABCDEF"
	}
	writeU := func(r rune) {
		b.WriteString(`\u`)
		b.WriteByte(hexDigits[(r>>12)&0xf])
		b.WriteByte(hexDigits[(r>>8)&0xf])
		b.WriteByte(hexDigits[(r>>4)&0xf])
		b.WriteByte(hexDigits[r&0xf])
	}
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '<':
			if htmlSafe {
				writeU(r)
			} else {
				b.WriteRune(r)
			}
		case '>':
			if htmlSafe {
				writeU(r)
			} else {
				b.WriteRune(r)
			}
		case '&':
			if htmlSafe {
				writeU(r)
			} else {
				b.WriteRune(r)
			}
		case '\u2028', '\u2029':
			if htmlSafe {
				writeU(r)
			} else {
				b.WriteRune(r)
			}
		default:
			if r < 0x20 {
				writeU(r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

func percentEncodeRFC3986(s string, upper bool) string {
	const hexLower = "0123456789abcdef"
	const hexUpper = "0123456789ABCDEF"
	digits := hexLower
	if upper {
		digits = hexUpper
	}
	isUnreserved := func(c byte) bool {
		return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~'
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isUnreserved(c) {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(digits[c>>4])
		b.WriteByte(digits[c&0xf])
	}
	return b.String()
}

func TestScrubRecognizedSecretEncodingsT034(t *testing.T) {
	secret := "enc-\"\\<>&\u2028\n\t-NOT-REAL-77"
	r := New()
	if err := r.RegisterSecretString(secret); err != nil {
		t.Fatalf("RegisterSecretString: %v", err)
	}
	raw := []byte(secret)
	encodings := map[string]string{
		"raw":           secret,
		"json-min-low":  minimalJSONEscape(secret, false, false),
		"json-min-up":   minimalJSONEscape(secret, true, false),
		"json-html-low": minimalJSONEscape(secret, false, true),
		"json-html-up":  minimalJSONEscape(secret, true, true),
		"url-low":       percentEncodeRFC3986(secret, false),
		"url-up":        percentEncodeRFC3986(secret, true),
		"b64-std":       base64.StdEncoding.EncodeToString(raw),
		"b64-rawstd":    base64.RawStdEncoding.EncodeToString(raw),
		"b64-url":       base64.URLEncoding.EncodeToString(raw),
		"b64-rawurl":    base64.RawURLEncoding.EncodeToString(raw),
		"hex-low":       hex.EncodeToString(raw),
		"hex-up":        strings.ToUpper(hex.EncodeToString(raw)),
	}
	seen := map[string]bool{}
	for name, enc := range encodings {
		seen[enc] = true
		in := "pre " + enc + " post"
		out := r.Scrub(in)
		if out != "pre [REDACTED:SECRET] post" {
			t.Errorf("encoding %s not scrubbed cleanly (out len=%d)", name, len(out))
		}
		if containsAnySecretNeedle(out, r) {
			t.Errorf("encoding %s left a registered needle in output", name)
		}
		if again := r.Scrub(out); again != out {
			t.Errorf("encoding %s scrub not idempotent", name)
		}
	}
	if len(seen) < 10 {
		t.Fatalf("test fixture generated too few distinct encodings (%d)", len(seen))
	}

	// Short secrets (< minEncodedSecretBytes) are matched raw-only.
	short := "xy"
	r2 := New()
	if err := r2.RegisterSecretString(short); err != nil {
		t.Fatalf("RegisterSecretString(short): %v", err)
	}
	snap := r2.load()
	if len(snap.secrets) != 1 || len(snap.secrets[0].needles) != 1 {
		t.Fatalf("short secret needles = %d, want 1 (raw only)", len(snap.secrets[0].needles))
	}
	if got := r2.Scrub("raw xy ok"); got != "raw [REDACTED:SECRET] ok" {
		t.Fatalf("short raw secret = %q", got)
	}
	hexShort := hex.EncodeToString([]byte(short))
	if got := r2.Scrub("hex " + hexShort + " ok"); got != "hex "+hexShort+" ok" {
		t.Fatalf("short secret encoded form was scrubbed below minEncodedSecretBytes: %q", got)
	}
}

func TestScrubLongestFirstOverlapMergeT034(t *testing.T) {
	r := New()
	for _, s := range []string{"abcdefghij", "efghijklmn", "fghij"} {
		if err := r.RegisterSecretString(s); err != nil {
			t.Fatalf("RegisterSecretString: %v", err)
		}
	}
	out := r.Scrub("x abcdefghijklmn y")
	if out != "x [REDACTED:SECRET] y" {
		t.Fatalf("overlapping secrets output len=%d, want single secret token", len(out))
	}
	for _, frag := range []string{"abcd", "klmn", "fghij"} {
		if strings.Contains(out, frag) {
			t.Fatalf("overlap left fragment %q", frag)
		}
	}

	// Secret overlapped by a pattern: merged interval contains secret -> SECRET.
	r2 := New()
	if err := r2.RegisterSecretString("efghijklmn"); err != nil {
		t.Fatal(err)
	}
	if err := r2.RegisterPattern("p", `abcdefghij`); err != nil {
		t.Fatal(err)
	}
	out = r2.Scrub("x abcdefghijklmn y")
	if out != "x [REDACTED:SECRET] y" {
		t.Fatalf("secret+pattern overlap output len=%d, want secret token", len(out))
	}

	// Adjacent intervals stay separate (strict overlap merge).
	r3 := New()
	if err := r3.RegisterSecretString("AAAA1111"); err != nil {
		t.Fatal(err)
	}
	out = r3.Scrub("AAAA1111BBBB2222")
	if out != "[REDACTED:SECRET]BBBB2222" {
		t.Fatalf("adjacent secret scrub = %q", out)
	}
}

func TestBuiltInPatternsTokenSafeT034(t *testing.T) {
	r := New()
	tokens := []string{
		"[REDACTED:nil]", "[REDACTED:InvalidUTF8]", "[REDACTED:Oversize]",
		"[REDACTED:FormatError]", "[REDACTED:SensitiveKey]", "[REDACTED:SECRET]",
		"[REDACTED:Unimplemented]", "[REDACTED:RedactPanic]", "[REDACTED:RedactOversize]",
		"[REDACTED:RedactInvalid]", "[REDACTED:LogError]", "[REDACTED:KeyInvalid]",
		"[REDACTED:DuplicateKey]", "[REDACTED:slog.group]", "[REDACTED:JSONInvalid]",
		"[REDACTED:Idempotence]",
	}
	for _, p := range r.load().patterns {
		tokens = append(tokens, "[REDACTED:PATTERN:"+p.name+"]")
	}
	for _, tok := range tokens {
		if got := r.Scrub(tok); got != tok {
			t.Errorf("built-in pattern rewrote reserved token (len got=%d want=%d)", len(got), len(tok))
		}
	}
	// Header/assignment built-ins must not match a placeholder value.
	probes := []string{
		"password:[REDACTED:SECRET]",
		"password: [REDACTED:SECRET]",
		`password:"[REDACTED:SECRET]"`,
		"Authorization: Bearer [REDACTED:SECRET]",
		"api_key=[REDACTED:SECRET]",
		"token=[REDACTED:SensitiveKey]",
	}
	for _, probe := range probes {
		if got := r.Scrub(probe); got != probe {
			t.Errorf("token-safe built-in rewrote placeholder probe (len got=%d want=%d)", len(got), len(probe))
		}
	}
	// Real values are still matched.
	out := r.Scrub("password:s3cr3t")
	if strings.Contains(out, "s3cr3t") || !strings.Contains(out, "[REDACTED:PATTERN:generic_secret_assignment]") {
		t.Fatalf("generic_secret_assignment did not scrub real value (len=%d)", len(out))
	}
	out = r.Scrub("Authorization: Bearer abcdefghijklmnop")
	if strings.Contains(out, "abcdefghijklmnop") || !strings.Contains(out, "[REDACTED:PATTERN:authorization_header]") {
		t.Fatalf("authorization_header did not scrub real value (len=%d)", len(out))
	}
}

func TestPinnedBoundsAndOverflowT034(t *testing.T) {
	if maxIntervals != 8192 {
		t.Fatalf("maxIntervals = %d, want 8192", maxIntervals)
	}
	if maxNeedlesPerSecret != 16 {
		t.Fatalf("maxNeedlesPerSecret = %d, want 16", maxNeedlesPerSecret)
	}
	if maxNeedlesTotal != 16384 {
		t.Fatalf("maxNeedlesTotal = %d, want 16384", maxNeedlesTotal)
	}
	if minEncodedSecretBytes != 8 {
		t.Fatalf("minEncodedSecretBytes = %d, want 8", minEncodedSecretBytes)
	}
	if MaxValueBytes != 4096 || MaxEmitBytes != 8192 {
		t.Fatalf("MaxValueBytes/MaxEmitBytes = %d/%d, want 4096/8192", MaxValueBytes, MaxEmitBytes)
	}
	if maxPatterns != 256 || maxRegisteredSecrets != 4096 || maxSecretBytes != 1<<20 {
		t.Fatalf("existing bounds changed: patterns=%d secrets=%d secretBytes=%d", maxPatterns, maxRegisteredSecrets, maxSecretBytes)
	}

	// Generated needles for a long secret stay within maxNeedlesPerSecret.
	r := New()
	if err := r.RegisterSecretString("enc-\"\\<>&\u2028\n\t-NOT-REAL-77"); err != nil {
		t.Fatal(err)
	}
	snap := r.load()
	if got := len(snap.secrets[0].needles); got < 10 || got > maxNeedlesPerSecret {
		t.Fatalf("secret needles = %d, want 10..%d", got, maxNeedlesPerSecret)
	}

	// maxIntervals overflow -> [REDACTED:Oversize].
	r2 := New()
	if err := r2.RegisterSecretString("x"); err != nil {
		t.Fatalf("RegisterSecretString(x): %v", err)
	}
	if err := r2.RegisterPattern("p", `x`); err != nil {
		t.Fatalf("RegisterPattern(p, x): %v", err)
	}
	input := strings.Repeat("x", MaxEmitBytes)
	if got := r2.Scrub(input); got != sentinelOversize {
		t.Fatalf("maxIntervals overflow output len=%d, want Oversize sentinel", len(got))
	}

	// maxNeedlesTotal overflow is rejected at registration (no secret echo).
	r3 := New()
	cur := r3.load()
	fakeNeeded := maxNeedlesTotal - len(cur.patterns) - 1
	if fakeNeeded < 1 {
		t.Fatal("test setup: unexpected pattern count")
	}
	fakeNeedles := make([]string, fakeNeeded)
	for i := range fakeNeedles {
		fakeNeedles[i] = fmt.Sprintf("fake-needle-%d", i)
	}
	near := &snapshot{
		secrets:     []secretEntry{{raw: []byte("fake-secret"), needles: fakeNeedles}},
		patterns:    cur.patterns,
		sensitive:   cur.sensitive,
		scanNeedles: fakeNeedles,
	}
	r3.snap.Store(near)
	err := r3.RegisterSecretString("some-new-secret-NOT-REAL-123456")
	if err == nil {
		t.Fatal("RegisterSecretString accepted secret exceeding maxNeedlesTotal")
	}
	if strings.Contains(err.Error(), "some-new-secret") {
		t.Fatal("registration error echoed secret value")
	}
	if r3.SecretCount() != 1 {
		t.Fatalf("SecretCount = %d, want 1 after rejected registration", r3.SecretCount())
	}

	// Invalid registration inputs still fail closed with no echo.
	if err := r3.RegisterSecretString(""); err == nil {
		t.Fatal("empty secret accepted")
	}
	if err := r3.RegisterPattern("bad", `REDACTED`); err == nil {
		t.Fatal("token-matching pattern accepted")
	}
}

func TestScrubInvalidUTF8AndMidRuneT034(t *testing.T) {
	r := New()
	if err := r.RegisterSecretBytes([]byte{0xE2, 0x82}); err != nil {
		t.Fatal(err) // first two bytes of euro sign E2 82 AC
	}
	in := "price €5"
	out := r.Scrub(in)
	if !utf8.ValidString(out) {
		t.Fatal("Scrub returned invalid UTF-8")
	}
	if strings.Contains(out, string([]byte{0xE2, 0x82})) {
		t.Fatal("Scrub leaked raw-byte secret")
	}
	if got := r.Scrub(string([]byte{0xff})); got != sentinelInvalidUTF8 {
		t.Fatalf("invalid UTF-8 scrub sentinel wrong")
	}
}

func TestScrubJSONLineBasicAndJSONValidityT034(t *testing.T) {
	r := New()
	secret := "jsonline-secret-NOT-REAL-4242"
	if err := r.RegisterSecretString(secret); err != nil {
		t.Fatal(err)
	}
	line := `{"time":"2026-12-16T00:00:00Z","level":"info","msg":"hello ` + secret + `","attrs":{"note":"n"}}`
	out := r.ScrubJSONLine(line)
	if strings.Contains(out, secret) {
		t.Fatal("ScrubJSONLine leaked secret")
	}
	if !json.Valid([]byte(out)) {
		t.Fatalf("ScrubJSONLine output is not valid JSON (len=%d)", len(out))
	}
	want := `{"time":"2026-12-16T00:00:00Z","level":"info","msg":"hello [REDACTED:SECRET]","attrs":{"note":"n"}}`
	if out != want {
		t.Fatalf("ScrubJSONLine output mismatch (len=%d)", len(out))
	}
	if again := r.ScrubJSONLine(out); again != out {
		t.Fatal("ScrubJSONLine not idempotent")
	}
	if got := r.ScrubJSONLine(""); got != sentinelJSONInvalid {
		t.Fatalf("ScrubJSONLine(empty) = %q, want JSONInvalid", got)
	}
	big := `{"msg":"` + strings.Repeat("a", MaxEmitBytes) + `"}`
	if got := r.ScrubJSONLine(big); got != sentinelOversize {
		t.Fatalf("oversize ScrubJSONLine = %q, want Oversize", got)
	}
	if got := r.ScrubJSONLine(string([]byte{0xff})); got != sentinelInvalidUTF8 {
		t.Fatalf("invalid UTF-8 ScrubJSONLine = %q, want InvalidUTF8", got)
	}
	for _, tok := range []string{sentinelJSONInvalid, sentinelInvalidUTF8, sentinelOversize, sentinelIdempotence, sentinelSecret} {
		if got := r.ScrubJSONLine(tok); got != tok {
			t.Fatalf("ScrubJSONLine fixed sentinel not fixed point (len got=%d want=%d)", len(got), len(tok))
		}
	}
}
