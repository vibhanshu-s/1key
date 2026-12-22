package redaction

import (
	"regexp"
	"strings"
	"unicode"
)

// patternEntry is a compiled secret-detection pattern. Scrub replaces the
// whole match interval with [REDACTED:PATTERN:<name>]; capture groups are not
// used for replacement.
type patternEntry struct {
	name string
	re   *regexp.Regexp
}

// defaultPatternSpecs lists the built-in secret/canary detection patterns.
// Go's regexp engine (RE2) guarantees linear-time matching (no catastrophic
// backtracking). Patterns are ordered specific-to-generic; the whole match is
// replaced with [REDACTED:PATTERN:<name>], so no benign context is
// preserved via capture groups.
var defaultPatternSpecs = []struct {
	name string
	expr string
}{
	{
		name: "private_key_block",
		expr: `(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`,
	},
	{
		// Fail closed: a truncated/unterminated private key block is redacted
		// from the BEGIN marker to the end of the input/artifact. Ordered after
		// the complete-block pattern so complete blocks are matched precisely.
		name: "private_key_block_incomplete",
		expr: `(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*`,
	},
	{
		name: "authorization_header",
		expr: `(?i)\b(?:authorization|proxy-authorization)\b["']?\s*[:=]\s*["']?(?:(?:bearer|basic|token)\s+)?(?:[^\[\s"',;]+)`,
	},
	{
		name: "api_key_header",
		expr: `(?i)\b(?:x-api-key|x-goog-api-key|api-key|api_key|apikey)\b["']?\s*[:=]\s*["']?(?:[^\[\s"',;}&]+)`,
	},
	{
		name: "bearer_token",
		expr: `(?i)\bbearer\s+(?:[A-Za-z0-9._~+/=-]{8,})`,
	},
	{
		name: "jwt",
		expr: `\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b`,
	},
	{
		name: "sk_pk_rk_key",
		expr: `\b(?:sk|pk|rk)-(?:ant-|proj-|svcacct-|admin-|live-|test-)?[A-Za-z0-9_-]{16,}\b`,
	},
	{
		name: "stripe_like_key",
		expr: `\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b`,
	},
	{
		name: "groq_like_key",
		expr: `\bgsk_[A-Za-z0-9]{20,}\b`,
	},
	{
		name: "github_token",
		expr: `\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b`,
	},
	{
		name: "github_pat",
		expr: `\bgithub_pat_[A-Za-z0-9_]{20,}\b`,
	},
	{
		name: "aws_access_key_id",
		expr: `\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`,
	},
	{
		name: "google_api_key",
		expr: `\bAIza[0-9A-Za-z_-]{20,}\b`,
	},
	{
		name: "slack_token",
		expr: `\bxox[baprs]-[0-9A-Za-z-]{10,}\b`,
	},
	{
		name: "canary_token",
		expr: `\b1API-CANARY-[A-Za-z0-9._-]+\b`,
	},
	{
		name: "generic_secret_assignment",
		expr: `(?i)\b(?:password|passwd|passphrase|client_secret|access_token|refresh_token|api_key|apikey|secret|token)\b["']?\s*[:=]\s*["']?(?:[^\[\s"',;}&]{3,})`,
	},
}

// defaultPatternEntries compiles the built-in patterns once. Compilation
// failures are programming errors in package constants and panic at init.
func defaultPatternEntries() []patternEntry {
	entries := make([]patternEntry, 0, len(defaultPatternSpecs))
	for _, spec := range defaultPatternSpecs {
		entries = append(entries, compilePatternEntry(spec.name, regexp.MustCompile(spec.expr)))
	}
	return entries
}

func compilePatternEntry(name string, re *regexp.Regexp) patternEntry {
	return patternEntry{name: name, re: re}
}

// defaultSensitiveKeys returns the normalized keys whose structured values are
// always replaced regardless of value content. A key matches when:
//   - its normalized whole form is in the set ("api_key", "X-API-Key",
//     "xApiKey"); or
//   - any separator/camelCase segment equals a sensitive token
//     ("openai_api_key", "db_password", "provider_token", "DBPassword"); or
//   - its normalized whole form ends with a sensitive suffix
//     ("openaiapikey", "dbpassword", "providertoken").
//
// False-positive trade-off: segment/suffix matching deliberately over-redacts
// ambiguous compound names such as "token_count" (contains the "token"
// segment). Bare "key" is matched only as an exact key or segment (never as a
// suffix) so "monkey" and "keyboard" are not redacted. Arbitrary custom names
// require AddSensitiveKey; false negatives are possible for invented wording.
func defaultSensitiveKeys() map[string]struct{} {
	keys := []string{
		"authorization", "proxyauthorization", "auth",
		"xapikey", "xgoogapikey", "apikey", "apikeys", "key",
		"password", "passwd", "passphrase",
		"secret", "secrets", "clientsecret", "secretkey",
		"privatekey", "signingkey", "encryptionkey", "masterkey",
		"accesskey", "secretaccesskey",
		"token", "accesstoken", "refreshtoken", "idtoken", "sessiontoken",
		"authtoken", "bearertoken", "virtualkey", "rawkey",
		"credential", "credentials", "upstreamcredential", "upstreamcredentials",
		"cookie", "setcookie", "kek", "dek", "recoverykey", "backupkey",
	}
	out := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		out[normalizeKey(k)] = struct{}{}
	}
	return out
}

// isSensitiveKeySet reports whether key (or one of its segments/suffix)
// denotes a sensitive field in the immutable sensitive-key set.
func isSensitiveKeySet(sensitive map[string]struct{}, key string) bool {
	if len(sensitive) == 0 {
		return false
	}
	whole := normalizeKey(key)
	if whole == "" {
		return false
	}
	if _, ok := sensitive[whole]; ok {
		return true
	}
	// Concatenated forms without separators: "openai_api_key" normalized is
	// "openaiapikey" and ends with "apikey". Bare "key" is excluded from suffix
	// matching to avoid false positives like "monkey"/"keyboard".
	for sensitiveName := range sensitive {
		if sensitiveName == "key" || len(sensitiveName) < 3 {
			continue
		}
		if strings.HasSuffix(whole, sensitiveName) {
			return true
		}
	}
	// Separator and camelCase segments: "db_password" -> db,password;
	// "DBPassword" -> db,password; "openai_api_key" -> openai,api,key.
	for _, segment := range keySegments(key) {
		if segment == "" {
			continue
		}
		if _, ok := sensitive[segment]; ok {
			return true
		}
	}
	return false
}

// keySegments splits a field name on non-alphanumeric separators and camelCase
// boundaries, returning normalized lowercase segments.
func keySegments(s string) []string {
	runes := []rune(s)
	var segments []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			segments = append(segments, normalizeKey(string(cur)))
			cur = cur[:0]
		}
	}
	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if len(cur) > 0 && unicode.IsUpper(r) {
			prev := cur[len(cur)-1]
			nextIsLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextIsLower) {
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return segments
}

// normalizeKey lowercases and strips non-alphanumeric characters so common
// field name styles compare equal.
func normalizeKey(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(unicode.ToLower(r))
		}
	}
	return b.String()
}
