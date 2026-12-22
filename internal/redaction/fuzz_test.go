package redaction

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestFuzzSeedCorpusScrubV2(t *testing.T) {
	// Seed sanity checks mirroring the fuzz properties with concrete vectors.
	r := New()
	_ = r.RegisterSecretString("fuzz-seed-secret-NOT-REAL-123456")
	for _, in := range []string{
		"hello", "password:xy", "x\n", "\xff", "[REDACTED:SECRET]",
		"fuzz-seed-secret-NOT-REAL-123456",
		strings.Repeat("a", MaxEmitBytes+1),
	} {
		out := r.Scrub(in)
		if !utf8.ValidString(out) || len(out) > MaxEmitBytes {
			t.Fatal("seed output violates UTF-8/bounds")
		}
		if again := r.Scrub(out); again != out {
			t.Fatalf("seed scrub not idempotent (input len=%d)", len(in))
		}
		if containsAnySecretNeedle(out, r) {
			t.Fatal("seed output leaked registered secret needle")
		}
	}
}

func FuzzScrubIdempotenceAndNoLeak(f *testing.F) {
	f.Add("hello password:world", "secret-value-123")
	f.Add("password:xy", "xy")
	f.Add("[REDACTED:SECRET] a\"b\\c", "a\"b")
	f.Add("line1\nline2 TOKEN-1234", "TOKEN-1234")
	f.Add(string([]byte{0xff, 0xfe, 'a'}), "caf\xc3\xa9-secret")
	f.Add(strings.Repeat("ab", 64), "x")
	f.Fuzz(func(t *testing.T, input, secret string) {
		if len(input) > MaxEmitBytes+64 {
			input = input[:MaxEmitBytes+64]
		}
		r := New()
		registered := false
		if len(secret) >= 1 && len(secret) <= 256 {
			if err := r.RegisterSecretString(secret); err == nil {
				registered = true
			}
		}
		// A fuzz secret may be a substring of the pattern token; registration
		// rejection is fail-closed and part of the contract.
		_ = r.RegisterPattern("fixed_tok", `TOKEN-[0-9]{4}`)
		out := r.Scrub(input)
		if !utf8.ValidString(out) {
			t.Fatal("Scrub returned invalid UTF-8")
		}
		if len(out) > MaxEmitBytes {
			t.Fatal("Scrub output exceeds MaxEmitBytes")
		}
		if again := r.Scrub(out); again != out {
			t.Fatal("Scrub not idempotent")
		}
		if registered && containsAnySecretNeedle(out, r) {
			t.Fatal("Scrub output contains a registered secret needle")
		}
		// Idempotence sentinel itself must be a fixed point.
		if out == sentinelIdempotence && r.Scrub(out) != out {
			t.Fatal("Idempotence sentinel not stable")
		}
	})
}

func isFixedSentinel(s string, r *Registry) bool {
	for _, tok := range []string{
		sentinelNil, sentinelInvalidUTF8, sentinelOversize, sentinelFormatError,
		sentinelSensitiveKey, sentinelSecret, sentinelUnimplemented, sentinelRedactPanic,
		sentinelRedactOversize, sentinelRedactInvalid, sentinelLogError, sentinelKeyInvalid,
		sentinelDuplicateKey, sentinelSlogGroup, sentinelJSONInvalid, sentinelIdempotence,
	} {
		if s == tok {
			return true
		}
	}
	if r != nil {
		for _, p := range r.load().patterns {
			if s == "[REDACTED:PATTERN:"+p.name+"]" {
				return true
			}
		}
	}
	return false
}

func secretFormsForFuzz(secret string) []string {
	if secret == "" || len(secret) < minEncodedSecretBytes {
		return []string{secret}
	}
	raw := []byte(secret)
	forms := []string{
		secret,
		minimalJSONEscape(secret, false, false),
		minimalJSONEscape(secret, true, false),
		minimalJSONEscape(secret, false, true),
		minimalJSONEscape(secret, true, true),
		percentEncodeRFC3986(secret, false),
		percentEncodeRFC3986(secret, true),
		base64.StdEncoding.EncodeToString(raw),
		base64.RawStdEncoding.EncodeToString(raw),
		base64.URLEncoding.EncodeToString(raw),
		base64.RawURLEncoding.EncodeToString(raw),
		hex.EncodeToString(raw),
		strings.ToUpper(hex.EncodeToString(raw)),
	}
	seen := map[string]bool{}
	out := forms[:0]
	for _, f := range forms {
		if len(f) > MaxEmitBytes || seen[f] {
			continue
		}
		seen[f] = true
		out = append(out, f)
	}
	return out
}

func FuzzScrubJSONLineIdempotenceAndNoLeak(f *testing.F) {
	f.Add("hello", "VALUE", "json-secret-123456", `{"msg":"hello"}`)
	f.Add(`a"b`, "<>", `a"b`, `{"a":"\uD83D\uDE00"}`)
	f.Add("password:abc", "x\ny", "abcdefgh", `not json`)
	f.Add("[REDACTED:outer x]", "quote\"", "q", `{"a":"b","c":[1,true,null]}`)
	f.Fuzz(func(t *testing.T, msg, attr, secret, raw string) {
		if len(msg) > 256 {
			msg = msg[:256]
		}
		if len(attr) > 256 {
			attr = attr[:256]
		}
		if len(raw) > MaxEmitBytes+64 {
			raw = raw[:MaxEmitBytes+64]
		}
		r := New()
		registered := false
		if len(secret) >= 1 && len(secret) <= 128 {
			if err := r.RegisterSecretString(secret); err == nil {
				registered = true
			}
		}
		_ = r.RegisterPattern("fixed_tok", `TOKEN-[0-9]{4}`)

		msgJSON, err := json.Marshal(msg)
		if err != nil {
			t.Fatalf("marshal msg: %v", err)
		}
		attrJSON, err := json.Marshal(attr)
		if err != nil {
			t.Fatalf("marshal attr: %v", err)
		}
		line := fmt.Sprintf(`{"time":"2026-12-16T10:11:12Z","level":"info","msg":%s,"attrs":{"note":%s}}`, msgJSON, attrJSON)
		out := r.ScrubJSONLine(line)
		if !utf8.ValidString(out) {
			t.Fatal("ScrubJSONLine returned invalid UTF-8")
		}
		if !isFixedSentinel(out, r) && !json.Valid([]byte(out)) {
			t.Fatal("ScrubJSONLine output is neither a fixed sentinel nor valid JSON")
		}
		if again := r.ScrubJSONLine(out); again != out {
			t.Fatal("ScrubJSONLine not idempotent on built line")
		}
		if registered {
			for _, form := range secretFormsForFuzz(secret) {
				if strings.Contains(out, form) {
					t.Fatal("ScrubJSONLine output contains a registered secret form")
				}
			}
		}

		// Malformed/arbitrary raw input: fixed sentinel or valid JSON, stable.
		rawOut := r.ScrubJSONLine(raw)
		if !utf8.ValidString(rawOut) {
			t.Fatal("ScrubJSONLine(raw) returned invalid UTF-8")
		}
		if !isFixedSentinel(rawOut, r) && !json.Valid([]byte(rawOut)) {
			t.Fatal("ScrubJSONLine(raw) output is neither fixed sentinel nor valid JSON")
		}
		if again := r.ScrubJSONLine(rawOut); again != rawOut {
			t.Fatal("ScrubJSONLine not idempotent on raw input")
		}
		if registered {
			for _, form := range secretFormsForFuzz(secret) {
				if strings.Contains(rawOut, form) {
					t.Fatal("ScrubJSONLine(raw) output contains a registered secret form")
				}
			}
		}
	})
}
