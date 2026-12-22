package logx

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"1api.local/core/internal/redaction"
)

func logxPercentEncode(s string, upper bool) string {
	const lower = "0123456789abcdef"
	const upperHex = "0123456789ABCDEF"
	digits := lower
	if upper {
		digits = upperHex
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

func logxSecretForms(secret string) []string {
	if secret == "" || len(secret) < 8 {
		return []string{secret}
	}
	raw := []byte(secret)
	forms := []string{
		secret,
		logxPercentEncode(secret, false),
		logxPercentEncode(secret, true),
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
		if len(f) > redaction.MaxEmitBytes || seen[f] {
			continue
		}
		seen[f] = true
		out = append(out, f)
	}
	return out
}

func logxLeakCheck(t *testing.T, line, secret string) {
	t.Helper()
	forms := logxSecretForms(secret)
	for _, form := range forms {
		if form != "" && strings.Contains(line, form) {
			t.Fatal("emitted log line contains a registered secret form")
		}
	}
	var rec record
	if err := json.Unmarshal([]byte(line), &rec); err != nil {
		t.Fatalf("unmarshal emitted line: %v", err)
	}
	for _, form := range forms {
		if form == "" {
			continue
		}
		if strings.Contains(rec.Msg, form) {
			t.Fatal("emitted msg contains a registered secret form")
		}
		for _, v := range rec.Attrs {
			if strings.Contains(v, form) {
				t.Fatal("emitted attr contains a registered secret form")
			}
		}
	}
}

func FuzzLogxLineIdempotenceAndNoLeak(f *testing.F) {
	f.Add("hello", "VALUE", "logx-fuzz-secret-123456")
	f.Add("password:xy", "x\ny", "xy")
	f.Add(`a"b`, "quote\"", `a"b`)
	f.Add("[REDACTED:outer x]", "<>&\u2028", "<>&-secret-123")
	f.Add(string([]byte{0xff, 0xfe}), "attr", "secret-12345678")
	f.Fuzz(func(t *testing.T, msg, attrVal, secret string) {
		if len(msg) > 256 {
			msg = msg[:256]
		}
		if len(attrVal) > 256 {
			attrVal = attrVal[:256]
		}
		reg := redaction.New()
		registered := false
		if len(secret) >= 1 && len(secret) <= 128 {
			if err := reg.RegisterSecretString(secret); err == nil {
				registered = true
			}
		}
		var buf bytes.Buffer
		l, err := New(&buf, Options{Level: LevelDebug, Registry: reg, Now: fixedNow})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		l.Info(msg,
			String("note", attrVal),
			String("password", secret),
			Any("any", attrVal),
			Err("error", errors.New(attrVal)),
		)
		raw := buf.String()
		if raw == "" {
			return // fail-closed drop (e.g. pathological structural secret)
		}
		if !utf8.ValidString(raw) {
			t.Fatal("emitted log line is not valid UTF-8")
		}
		trimmed := strings.TrimRight(raw, "\n")
		if strings.Contains(trimmed, "\n") {
			t.Fatal("emitted more than one line for one log call")
		}
		if !json.Valid([]byte(trimmed)) {
			t.Fatal("emitted log line is not valid JSON")
		}
		if again := reg.ScrubJSONLine(trimmed); again != trimmed {
			t.Fatal("ScrubJSONLine not idempotent on emitted line")
		}
		var rec record
		if err := json.Unmarshal([]byte(trimmed), &rec); err != nil {
			t.Fatalf("unmarshal emitted record: %v", err)
		}
		isFallback := rec.Msg == "[REDACTED:LogError]" || rec.Msg == "[REDACTED:Oversize]"
		if !isFallback {
			if rec.Attrs["password"] != "[REDACTED:SensitiveKey]" {
				t.Fatal("exact sensitive-key attr did not render [REDACTED:SensitiveKey]")
			}
		} else if len(rec.Attrs) != 0 {
			t.Fatal("fallback record must have empty attrs")
		}
		if registered {
			logxLeakCheck(t, trimmed, secret)
		}
	})
}
