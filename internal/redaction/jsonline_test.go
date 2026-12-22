package redaction

// JSON-line scanner, escape/surrogate span mapping, key-schema/raw-scan
// resolution, decoded-value matching and unified raw-coordinate merge tests.

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func mustRegister(t *testing.T, r *Registry, secret string) {
	t.Helper()
	if err := r.RegisterSecretString(secret); err != nil {
		t.Fatalf("RegisterSecretString: %v", err)
	}
}

func TestScrubJSONLineSimpleEscapesWholeEscapeReplacement(t *testing.T) {
	r := New()
	mustRegister(t, r, `a"b`)
	line := `{"time":"T","level":"info","msg":"a\"b","attrs":{}}`
	out := r.ScrubJSONLine(line)
	want := `{"time":"T","level":"info","msg":"[REDACTED:SECRET]","attrs":{}}`
	if out != want {
		t.Fatalf("escaped-quote replacement mismatch (len=%d)", len(out))
	}
	if !json.Valid([]byte(out)) {
		t.Fatal("output invalid JSON")
	}
	if again := r.ScrubJSONLine(out); again != out {
		t.Fatal("not idempotent")
	}

	// Whole escape replacement for a secret matching part of an escape.
	r2 := New()
	mustRegister(t, r2, "Q") // Q -> \u0051 in the test line
	line2 := `{"msg":"\u0051"}`
	out2 := r2.ScrubJSONLine(line2)
	if out2 != `{"msg":"[REDACTED:SECRET]"}` {
		t.Fatalf("\\u escape replacement mismatch (len=%d)", len(out2))
	}
	if !json.Valid([]byte(out2)) {
		t.Fatal("\\u output invalid JSON")
	}

	// Newline/tab/backslash escapes mapping.
	r3 := New()
	mustRegister(t, r3, "line\nbreak")
	line3 := `{"msg":"line\nbreak"}`
	out3 := r3.ScrubJSONLine(line3)
	if out3 != `{"msg":"[REDACTED:SECRET]"}` {
		t.Fatalf("newline escape replacement mismatch (len=%d)", len(out3))
	}
	if !utf8.ValidString(out3) || !json.Valid([]byte(out3)) {
		t.Fatal("newline output invalid")
	}
}

func TestScrubJSONLineSurrogatePairWholeRawSpan(t *testing.T) {
	r := New()
	// U+1F600 emoji, raw UTF-8 length 4 (< minEncodedSecretBytes, raw only).
	emoji := "\U0001F600"
	mustRegister(t, r, emoji)
	line := `{"msg":"x\uD83D\uDE00y"}`
	out := r.ScrubJSONLine(line)
	if out != `{"msg":"x[REDACTED:SECRET]y"}` {
		t.Fatalf("surrogate pair replacement mismatch (len=%d)", len(out))
	}
	if !json.Valid([]byte(out)) {
		t.Fatal("surrogate output invalid JSON")
	}
	// With surrounding secret text: the whole 12-byte surrogate pair raw span
	// and both literals are replaced as one interval.
	r2 := New()
	secret := "x" + emoji + "y"
	mustRegister(t, r2, secret)
	line2 := `{"msg":"x\uD83D\uDE00y"}`
	out2 := r2.ScrubJSONLine(line2)
	if out2 != `{"msg":"[REDACTED:SECRET]"}` {
		t.Fatalf("surrounding surrogate secret mismatch (len=%d)", len(out2))
	}
	// Literal raw emoji in line also matches decoded and raw.
	r3 := New()
	mustRegister(t, r3, emoji)
	line3 := `{"msg":"` + emoji + `"}`
	if got := r3.ScrubJSONLine(line3); got != `{"msg":"[REDACTED:SECRET]"}` {
		t.Fatalf("literal emoji scrub mismatch (len=%d)", len(got))
	}
}

func TestScrubJSONLineMalformedJSONReturnsJSONInvalid(t *testing.T) {
	r := New()
	mustRegister(t, r, "json-invalid-secret-NOT-REAL-1")
	cases := []struct {
		name string
		line string
	}{
		{"unclosed object", `{"msg":"a"`},
		{"lone high surrogate", `{"msg":"\uD83D"}`},
		{"lone low surrogate", `{"msg":"\uDE00"}`},
		{"high surrogate followed by letter", `{"msg":"\uD83Dx"}`},
		{"high surrogate followed by high surrogate", `{"msg":"\uD83D\uD83D"}`},
		{"invalid hex", `{"msg":"\u00G1"}`},
		{"short unicode escape", `{"msg":"\u00"}`},
		{"invalid simple escape", `{"msg":"\q"}`},
		{"raw control char", "{\"msg\":\"line\nbreak\"}"},
		{"raw tab in string", "{\"msg\":\"a\tb\"}"},
		{"leading zero number", `{"n":01}`},
		{"missing colon", `{"msg" "a"}`},
		{"trailing comma", `{"msg":"a",}`},
		{"trailing garbage", `{"msg":"a"}x`},
		{"single quote", `{'msg':'a'}`},
		{"empty", ``},
		{"whitespace only", "  \n\t "},
		{"bare word", `nullx`},
	}
	for _, tc := range cases {
		got := r.ScrubJSONLine(tc.line)
		if got != sentinelJSONInvalid {
			t.Errorf("%s: ScrubJSONLine = %q, want %q", tc.name, got, sentinelJSONInvalid)
		}
		if again := r.ScrubJSONLine(got); again != got {
			t.Errorf("%s: JSONInvalid sentinel not a fixed point", tc.name)
		}
	}
	// Valid JSON edge forms accepted and unchanged (no secret present).
	valid := []string{
		`null`, `true`, `false`, `0`, `-1.5e+3`, `"plain"`, `[1,"a",null]`,
		`{"a":"b","c":[{"d":"e"}]}`, " \n\t{\"a\":\"b\"}\r\n",
	}
	for _, line := range valid {
		got := r.ScrubJSONLine(line)
		if got != line {
			t.Errorf("valid JSON without secrets changed (len got=%d want=%d)", len(got), len(line))
		}
	}
}

func TestScrubJSONLineKeysNeverPatternScannedAndRawKeySecretFailsClosed(t *testing.T) {
	// Built-in/custom patterns scan decoded string VALUES only, never keys.
	r := New()
	line := `{"password":"plainvalue","message":"password:abc"}`
	out := r.ScrubJSONLine(line)
	want := `{"password":"plainvalue","message":"[REDACTED:PATTERN:generic_secret_assignment]"}`
	if out != want {
		t.Fatalf("key/value pattern scan mismatch (len=%d)", len(out))
	}
	if !json.Valid([]byte(out)) {
		t.Fatal("pattern output invalid JSON")
	}

	// A registered raw secret matching a key literal must fail closed (never
	// emit a mutated key/schema, even if JSON remains syntactically valid).
	r2 := New()
	mustRegister(t, r2, "msg")
	got := r2.ScrubJSONLine(`{"msg":"hello"}`)
	if got != sentinelJSONInvalid {
		t.Fatalf("raw secret in key literal = %q, want JSONInvalid", got)
	}

	// Structural punctuation secret causes fail-closed JSONInvalid.
	r3 := New()
	mustRegister(t, r3, `":"`)
	got = r3.ScrubJSONLine(`{"a":"b"}`)
	if got != sentinelJSONInvalid {
		t.Fatalf("structural secret = %q, want JSONInvalid", got)
	}

	// Raw secret matching across value/content and closing syntax: replaced
	// once, invalid JSON fails closed.
	r4 := New()
	mustRegister(t, r4, `VALUE"}`)
	got = r4.ScrubJSONLine(`{"a":"VALUE"}`)
	if got != sentinelJSONInvalid {
		t.Fatalf("boundary raw secret = %q, want JSONInvalid", got)
	}
}

func TestScrubJSONLineRawAndDecodedOverlapSecretPrecedence(t *testing.T) {
	r := New()
	secret := "overlap-json-secret-NOT-REAL-3131"
	mustRegister(t, r, secret)
	if err := r.RegisterPattern("p", `overlap-json-`); err != nil {
		t.Fatal(err)
	}
	line := `{"msg":"prefix ` + secret + ` suffix","attrs":{}}`
	out := r.ScrubJSONLine(line)
	if out != `{"msg":"prefix [REDACTED:SECRET] suffix","attrs":{}}` {
		t.Fatalf("overlap secret/pattern JSON output mismatch (len=%d)", len(out))
	}
	if !json.Valid([]byte(out)) {
		t.Fatal("output invalid JSON")
	}
	if again := r.ScrubJSONLine(out); again != out {
		t.Fatal("not idempotent")
	}

	// Encoded (base64) secret inside a decoded JSON string value is detected
	// by the decoded-value match engine.
	r2 := New()
	sec := "encoded-json-secret-NOT-REAL-99"
	mustRegister(t, r2, sec)
	encoded := base64.StdEncoding.EncodeToString([]byte(sec))
	got := r2.ScrubJSONLine(`{"msg":"` + encoded + `"}`)
	if got != `{"msg":"[REDACTED:SECRET]"}` {
		t.Fatalf("base64 encoded secret in JSON value not scrubbed (len=%d)", len(got))
	}
}

func TestScrubJSONLineNoInputMarkerTrust(t *testing.T) {
	r := New()
	secret := "marker-json-secret-NOT-REAL-7171"
	mustRegister(t, r, secret)
	if err := r.RegisterPattern("tok", `TOKEN-[0-9]{4}`); err != nil {
		t.Fatal(err)
	}
	lines := []string{
		`{"msg":"[REDACTED:x] ` + secret + `"}`,
		`{"msg":"[REDACTED:outer [REDACTED:inner ` + secret + `]]"}`,
		`{"msg":"[REDACTED:` + secret + `]"}`,
		`{"msg":"[REDACTED:unclosed ` + secret + `"}`,
		`{"msg":"{\"api_key\":\"TOKEN-1234\"}"}`,
		`{"msg":"` + secret + `","attrs":{"[REDACTED:key]":"` + secret + `"}}`,
	}
	for i, line := range lines {
		if !json.Valid([]byte(line)) {
			t.Fatalf("test fixture %d is not valid JSON", i)
		}
		out := r.ScrubJSONLine(line)
		if !utf8.ValidString(out) {
			t.Errorf("line %d: invalid UTF-8 output", i)
		}
		if strings.Contains(out, secret) || strings.Contains(out, "TOKEN-1234") {
			t.Errorf("line %d: secret/pattern leaked through fake markers", i)
		}
		if !json.Valid([]byte(out)) {
			t.Errorf("line %d: output not valid JSON", i)
		}
		if again := r.ScrubJSONLine(out); again != out {
			t.Errorf("line %d: not idempotent", i)
		}
	}
}
