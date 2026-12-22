package redaction

// Final-line scrub v2: encoding-aware longest-first exact secret matching,
// raw-coordinate interval merge, JSON-aware complete-line scrubbing with
// escape/surrogate span mapping, registration constraints and a verification-
// only candidate stability check for true idempotence.

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ---- reserved tokens and needles -------------------------------------------

func patternToken(name string) string { return "[REDACTED:PATTERN:" + name + "]" }

func needleSubstringOfReserved(needle string, snap *snapshot, extraToken string) bool {
	if needle == "" {
		return false
	}
	for _, tok := range fixedReservedTokens {
		if strings.Contains(tok, needle) {
			return true
		}
	}
	if snap != nil {
		for _, p := range snap.patterns {
			if strings.Contains(patternToken(p.name), needle) {
				return true
			}
		}
	}
	if extraToken != "" && strings.Contains(extraToken, needle) {
		return true
	}
	return false
}

func patternMatchesReserved(re *regexp.Regexp, snap *snapshot, extraToken string) bool {
	for _, tok := range fixedReservedTokens {
		if re.MatchString(tok) {
			return true
		}
	}
	if snap != nil {
		for _, p := range snap.patterns {
			if re.MatchString(patternToken(p.name)) {
				return true
			}
		}
	}
	if extraToken != "" && re.MatchString(extraToken) {
		return true
	}
	return false
}

func isReservedToken(s string, snap *snapshot) bool {
	for _, tok := range fixedReservedTokens {
		if s == tok {
			return true
		}
	}
	if snap != nil {
		for _, p := range snap.patterns {
			if s == patternToken(p.name) {
				return true
			}
		}
	}
	return false
}

func generateSecretNeedles(secret []byte) []string {
	if len(secret) == 0 || len(secret) > MaxEmitBytes {
		return nil
	}
	out := make([]string, 0, 13)
	seen := make(map[string]struct{}, 13)
	add := func(s string) {
		if s == "" || len(s) > MaxEmitBytes {
			return
		}
		if _, dup := seen[s]; dup {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	add(string(secret))
	if len(secret) >= minEncodedSecretBytes {
		if utf8.Valid(secret) {
			add(jsonEscapeSecret(secret, false, false))
			add(jsonEscapeSecret(secret, true, false))
			add(jsonEscapeSecret(secret, false, true))
			add(jsonEscapeSecret(secret, true, true))
		}
		add(percentEncodeSecret(secret, false))
		add(percentEncodeSecret(secret, true))
		add(base64.StdEncoding.EncodeToString(secret))
		add(base64.RawStdEncoding.EncodeToString(secret))
		add(base64.URLEncoding.EncodeToString(secret))
		add(base64.RawURLEncoding.EncodeToString(secret))
		hx := hex.EncodeToString(secret)
		add(hx)
		add(strings.ToUpper(hx))
	}
	return out
}

func percentEncodeSecret(secret []byte, upper bool) string {
	const lower = "0123456789abcdef"
	const upperHex = "0123456789ABCDEF"
	digits := lower
	if upper {
		digits = upperHex
	}
	var b strings.Builder
	for _, c := range secret {
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(digits[c>>4])
		b.WriteByte(digits[c&0xf])
	}
	return b.String()
}

func jsonEscapeSecret(secret []byte, upperHex, htmlSafe bool) string {
	var b strings.Builder
	writeU := func(r rune) {
		const lower = "0123456789abcdef"
		const upper = "0123456789ABCDEF"
		digits := lower
		if upperHex {
			digits = upper
		}
		b.WriteString(`\u`)
		b.WriteByte(digits[(r>>12)&0xf])
		b.WriteByte(digits[(r>>8)&0xf])
		b.WriteByte(digits[(r>>4)&0xf])
		b.WriteByte(digits[r&0xf])
	}
	for i := 0; i < len(secret); {
		r, size := utf8.DecodeRune(secret[i:])
		if r == utf8.RuneError && size == 1 {
			// Invalid UTF-8: json escaped variants are not generated.
			return ""
		}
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
		case '<', '>', '&':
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
		i += size
	}
	return b.String()
}

func mergeScanNeedles(existing, added []string) []string {
	if len(added) == 0 {
		return existing
	}
	sortedAdded := make([]string, len(added))
	copy(sortedAdded, added)
	sort.SliceStable(sortedAdded, func(i, j int) bool {
		return len(sortedAdded[i]) > len(sortedAdded[j])
	})
	seen := make(map[string]struct{}, len(existing)+len(sortedAdded))
	for _, n := range existing {
		seen[n] = struct{}{}
	}
	out := make([]string, 0, len(existing)+len(sortedAdded))
	i, j := 0, 0
	for i < len(existing) || j < len(sortedAdded) {
		if j < len(sortedAdded) && (i >= len(existing) || len(sortedAdded[j]) > len(existing[i])) {
			n := sortedAdded[j]
			j++
			if _, dup := seen[n]; dup {
				continue
			}
			seen[n] = struct{}{}
			out = append(out, n)
			continue
		}
		out = append(out, existing[i])
		i++
	}
	return out
}

func buildScanNeedles(secrets []secretEntry) []string {
	if len(secrets) == 0 {
		return nil
	}
	all := make([]string, 0, len(secrets)*4)
	for _, sec := range secrets {
		all = append(all, sec.needles...)
	}
	sort.SliceStable(all, func(i, j int) bool {
		return len(all[i]) > len(all[j])
	})
	seen := make(map[string]struct{}, len(all))
	out := all[:0]
	for _, n := range all {
		if _, dup := seen[n]; dup {
			continue
		}
		seen[n] = struct{}{}
		out = append(out, n)
	}
	return out
}

// ---- interval collection, overlap merge and replacement --------------------

type matchInterval struct {
	start        int
	end          int
	secret       bool
	patternName  string
	patternOrder int
	patternStart int
}

type mergedInterval struct {
	start      int
	end        int
	secret     bool
	hasPattern bool
	name       string
	nameStart  int
	nameOrder  int
}

type scrubStatus int

const (
	scrubOK scrubStatus = iota
	scrubOversize
	scrubInvalidUTF8
)

func expandRuneBounds(s string, start, end int) (int, int) {
	if start < 0 {
		start = 0
	}
	if end > len(s) {
		end = len(s)
	}
	for start > 0 && start < len(s) && s[start]&0xC0 == 0x80 {
		start--
	}
	for end > 0 && end < len(s) && s[end]&0xC0 == 0x80 {
		end++
	}
	return start, end
}

// patternMatchAllowed implements the RE2-compatible post-match token-safety
// predicate: matches beginning with a reserved token prefix or whose
// value segment is a framework placeholder are voided.
func patternMatchAllowed(name, s string, m []int) bool {
	matched := s[m[0]:m[1]]
	if strings.HasPrefix(matched, "[REDACTED:") {
		return false
	}
	switch name {
	case "authorization_header", "api_key_header", "generic_secret_assignment":
		val := matched
		if idx := strings.IndexAny(val, ":="); idx >= 0 {
			val = val[idx+1:]
		}
		val = strings.TrimLeft(val, " \t\"'")
		if strings.HasPrefix(val, "[REDACTED:") {
			return false
		}
		if strings.EqualFold(val, "bearer") || strings.EqualFold(val, "basic") || strings.EqualFold(val, "token") {
			rest := strings.TrimLeft(s[m[1]:], " \t")
			if strings.HasPrefix(rest, "[REDACTED:") {
				return false
			}
		}
	}
	return true
}

func mergeIntervals(intervals []matchInterval) []mergedInterval {
	sort.Slice(intervals, func(i, j int) bool {
		a, b := intervals[i], intervals[j]
		if a.start != b.start {
			return a.start < b.start
		}
		if a.secret != b.secret {
			return a.secret
		}
		if a.end != b.end {
			return a.end < b.end
		}
		if a.patternStart != b.patternStart {
			return a.patternStart < b.patternStart
		}
		return a.patternOrder < b.patternOrder
	})
	merged := make([]mergedInterval, 0, len(intervals))
	for _, iv := range intervals {
		if len(merged) > 0 {
			cur := &merged[len(merged)-1]
			if iv.start < cur.end {
				if iv.end > cur.end {
					cur.end = iv.end
				}
				if iv.secret {
					cur.secret = true
				}
				if iv.patternName != "" {
					if !cur.hasPattern || iv.patternStart < cur.nameStart ||
						(iv.patternStart == cur.nameStart && iv.patternOrder < cur.nameOrder) {
						cur.hasPattern = true
						cur.name = iv.patternName
						cur.nameStart = iv.patternStart
						cur.nameOrder = iv.patternOrder
					}
				}
				continue
			}
		}
		m := mergedInterval{start: iv.start, end: iv.end, secret: iv.secret}
		if iv.patternName != "" {
			m.hasPattern = true
			m.name = iv.patternName
			m.nameStart = iv.patternStart
			m.nameOrder = iv.patternOrder
		}
		merged = append(merged, m)
	}
	return merged
}

func replaceIntervals(s string, merged []mergedInterval) string {
	var b strings.Builder
	b.Grow(len(s))
	last := 0
	for _, m := range merged {
		b.WriteString(s[last:m.start])
		if m.secret {
			b.WriteString(sentinelSecret)
		} else {
			b.WriteString("[REDACTED:PATTERN:")
			b.WriteString(m.name)
			b.WriteByte(']')
		}
		last = m.end
	}
	b.WriteString(s[last:])
	return b.String()
}

// ---- plain-text scrub ------------------------------------------------------

func collectPlainIntervals(s string, snap *snapshot) ([]matchInterval, scrubStatus) {
	intervals := make([]matchInterval, 0, 8)
	for _, needle := range snap.scanNeedles {
		if needle == "" {
			continue
		}
		for searchPos := 0; searchPos < len(s); {
			idx := strings.Index(s[searchPos:], needle)
			if idx < 0 {
				break
			}
			rawStart := searchPos + idx
			rawEnd := rawStart + len(needle)
			start, end := expandRuneBounds(s, rawStart, rawEnd)
			if len(intervals) >= maxIntervals {
				return nil, scrubOversize
			}
			intervals = append(intervals, matchInterval{start: start, end: end, secret: true})
			searchPos = rawStart + 1
		}
	}
	for order, p := range snap.patterns {
		matches := p.re.FindAllStringIndex(s, -1)
		for _, m := range matches {
			if m[0] == m[1] {
				continue
			}
			if !patternMatchAllowed(p.name, s, m) {
				continue
			}
			start, end := expandRuneBounds(s, m[0], m[1])
			if len(intervals) >= maxIntervals {
				return nil, scrubOversize
			}
			intervals = append(intervals, matchInterval{
				start:        start,
				end:          end,
				patternName:  p.name,
				patternOrder: order,
				patternStart: m[0],
			})
		}
	}
	return intervals, scrubOK
}

func scrubPlainOnce(s string, snap *snapshot) (string, scrubStatus) {
	intervals, st := collectPlainIntervals(s, snap)
	if st != scrubOK {
		return "", st
	}
	if len(intervals) == 0 {
		return s, scrubOK
	}
	merged := mergeIntervals(intervals)
	out := replaceIntervals(s, merged)
	if len(out) > MaxEmitBytes {
		return "", scrubOversize
	}
	if !utf8.ValidString(out) {
		return "", scrubInvalidUTF8
	}
	return out, scrubOK
}

// Scrub removes registered secrets (raw and recognized encodings) and pattern
// matches from s (layer 2, plain text; complete-output scrub). Input is UTF-8
// validated ([REDACTED:InvalidUTF8]) and bounded to MaxEmitBytes
// ([REDACTED:Oversize]). Placeholder-looking input is rescanned normally and
// never trusted or masked. All overlapping intervals are merged in one pass:
// a merged interval containing any registered-secret match becomes
// [REDACTED:SECRET], otherwise [REDACTED:PATTERN:<name>] chosen by earliest
// match start then registration order. Intervals are expanded to UTF-8 rune
// boundaries before replacement. A bounded verification-only candidate
// stability check enforces Scrub(Scrub(x)) == Scrub(x); an unstable candidate
// fails closed to [REDACTED:Idempotence]. Fixed framework sentinels are fixed
// points. Reads the registry snapshot lock-free.
func (r *Registry) Scrub(s string) string {
	if !utf8.ValidString(s) {
		return sentinelInvalidUTF8
	}
	if len(s) > MaxEmitBytes {
		return sentinelOversize
	}
	snap := r.load()
	if s == "" || isReservedToken(s, snap) {
		return s
	}
	cand, st := scrubPlainOnce(s, snap)
	switch st {
	case scrubOversize:
		return sentinelOversize
	case scrubInvalidUTF8:
		return sentinelInvalidUTF8
	}
	if len(cand) > MaxEmitBytes {
		return sentinelOversize
	}
	if !utf8.ValidString(cand) {
		return sentinelInvalidUTF8
	}
	if cand == s {
		return s
	}
	// Verification-only stability pass: no second replacement is emitted.
	verify, vst := scrubPlainOnce(cand, snap)
	if vst != scrubOK || verify != cand {
		return sentinelIdempotence
	}
	return cand
}

// Scrub removes registered secrets and pattern matches using the default
// registry.
func Scrub(s string) string { return defaultRegistry.Scrub(s) }

// ---- JSON line scanner -----------------------------------------------------

type jsonStringToken struct {
	isKey    bool
	decoded  []byte
	rawStart []int32
	rawEnd   []int32
}

type jsonLineScan struct {
	tokens   []jsonStringToken
	skeleton string
}

type jsonParser struct {
	s      string
	i      int
	tokens []jsonStringToken
	skel   strings.Builder
}

func parseJSONLine(s string) (*jsonLineScan, bool) {
	if !utf8.ValidString(s) {
		return nil, false
	}
	p := &jsonParser{s: s}
	p.skipWS()
	if p.i >= len(s) {
		return nil, false
	}
	if !p.parseValue() {
		return nil, false
	}
	p.skipWS()
	if p.i != len(s) {
		return nil, false
	}
	return &jsonLineScan{tokens: p.tokens, skeleton: p.skel.String()}, true
}

func (p *jsonParser) skipWS() {
	for p.i < len(p.s) {
		switch p.s[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		default:
			return
		}
	}
}

func isJSONDigit(c byte) bool { return c >= '0' && c <= '9' }

func (p *jsonParser) parseValue() bool {
	if p.i >= len(p.s) {
		return false
	}
	c := p.s[p.i]
	switch {
	case c == '{':
		return p.parseObject()
	case c == '[':
		return p.parseArray()
	case c == '"':
		tok, ok := p.parseString(false)
		if !ok {
			return false
		}
		p.tokens = append(p.tokens, tok)
		p.skel.WriteByte('$')
		return true
	case c == 't':
		if !strings.HasPrefix(p.s[p.i:], "true") {
			return false
		}
		p.i += 4
		p.skel.WriteString("true")
		return true
	case c == 'f':
		if !strings.HasPrefix(p.s[p.i:], "false") {
			return false
		}
		p.i += 5
		p.skel.WriteString("false")
		return true
	case c == 'n':
		if !strings.HasPrefix(p.s[p.i:], "null") {
			return false
		}
		p.i += 4
		p.skel.WriteString("null")
		return true
	case c == '-' || isJSONDigit(c):
		return p.parseNumber()
	default:
		return false
	}
}

func (p *jsonParser) parseObject() bool {
	p.i++ // '{'
	p.skel.WriteByte('{')
	p.skipWS()
	if p.i < len(p.s) && p.s[p.i] == '}' {
		p.i++
		p.skel.WriteByte('}')
		return true
	}
	for {
		p.skipWS()
		if p.i >= len(p.s) || p.s[p.i] != '"' {
			return false
		}
		tok, ok := p.parseString(true)
		if !ok {
			return false
		}
		p.tokens = append(p.tokens, tok)
		p.skel.WriteByte('K')
		p.skel.WriteString(strconv.Quote(string(tok.decoded)))
		p.skel.WriteByte('=')
		p.skipWS()
		if p.i >= len(p.s) || p.s[p.i] != ':' {
			return false
		}
		p.i++
		p.skipWS()
		if !p.parseValue() {
			return false
		}
		p.skel.WriteByte(',')
		p.skipWS()
		if p.i >= len(p.s) {
			return false
		}
		if p.s[p.i] == ',' {
			p.i++
			continue
		}
		if p.s[p.i] == '}' {
			p.i++
			p.skel.WriteByte('}')
			return true
		}
		return false
	}
}

func (p *jsonParser) parseArray() bool {
	p.i++ // '['
	p.skel.WriteByte('[')
	p.skipWS()
	if p.i < len(p.s) && p.s[p.i] == ']' {
		p.i++
		p.skel.WriteByte(']')
		return true
	}
	for {
		p.skipWS()
		if p.i >= len(p.s) {
			return false
		}
		if !p.parseValue() {
			return false
		}
		p.skel.WriteByte(',')
		p.skipWS()
		if p.i >= len(p.s) {
			return false
		}
		if p.s[p.i] == ',' {
			p.i++
			continue
		}
		if p.s[p.i] == ']' {
			p.i++
			p.skel.WriteByte(']')
			return true
		}
		return false
	}
}

func (p *jsonParser) parseNumber() bool {
	start := p.i
	if p.s[p.i] == '-' {
		p.i++
		if p.i >= len(p.s) {
			return false
		}
	}
	if p.s[p.i] == '0' {
		p.i++
	} else if p.s[p.i] >= '1' && p.s[p.i] <= '9' {
		p.i++
		for p.i < len(p.s) && isJSONDigit(p.s[p.i]) {
			p.i++
		}
	} else {
		return false
	}
	if p.i < len(p.s) && p.s[p.i] == '.' {
		p.i++
		if p.i >= len(p.s) || !isJSONDigit(p.s[p.i]) {
			return false
		}
		for p.i < len(p.s) && isJSONDigit(p.s[p.i]) {
			p.i++
		}
	}
	if p.i < len(p.s) && (p.s[p.i] == 'e' || p.s[p.i] == 'E') {
		p.i++
		if p.i < len(p.s) && (p.s[p.i] == '+' || p.s[p.i] == '-') {
			p.i++
		}
		if p.i >= len(p.s) || !isJSONDigit(p.s[p.i]) {
			return false
		}
		for p.i < len(p.s) && isJSONDigit(p.s[p.i]) {
			p.i++
		}
	}
	p.skel.WriteByte('N')
	p.skel.WriteString(p.s[start:p.i])
	return true
}

func parseHex4(s string) (int, bool) {
	if len(s) != 4 {
		return 0, false
	}
	v := 0
	for i := 0; i < 4; i++ {
		c := s[i]
		var d int
		switch {
		case c >= '0' && c <= '9':
			d = int(c - '0')
		case c >= 'a' && c <= 'f':
			d = int(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = int(c-'A') + 10
		default:
			return 0, false
		}
		v = v<<4 | d
	}
	return v, true
}

func appendDecoded(tok *jsonStringToken, b byte, rawStart, rawEnd int) {
	tok.decoded = append(tok.decoded, b)
	tok.rawStart = append(tok.rawStart, int32(rawStart))
	tok.rawEnd = append(tok.rawEnd, int32(rawEnd))
}

func (p *jsonParser) parseString(isKey bool) (jsonStringToken, bool) {
	tok := jsonStringToken{isKey: isKey}
	if p.i >= len(p.s) || p.s[p.i] != '"' {
		return tok, false
	}
	p.i++
	for {
		if p.i >= len(p.s) {
			return tok, false
		}
		c := p.s[p.i]
		if c == '"' {
			p.i++
			return tok, true
		}
		if c == '\\' {
			if p.i+1 >= len(p.s) {
				return tok, false
			}
			esc := p.s[p.i+1]
			switch esc {
			case '"', '\\', '/':
				appendDecoded(&tok, esc, p.i, p.i+2)
				p.i += 2
			case 'b':
				appendDecoded(&tok, 0x08, p.i, p.i+2)
				p.i += 2
			case 'f':
				appendDecoded(&tok, 0x0c, p.i, p.i+2)
				p.i += 2
			case 'n':
				appendDecoded(&tok, 0x0a, p.i, p.i+2)
				p.i += 2
			case 'r':
				appendDecoded(&tok, 0x0d, p.i, p.i+2)
				p.i += 2
			case 't':
				appendDecoded(&tok, 0x09, p.i, p.i+2)
				p.i += 2
			case 'u':
				if p.i+6 > len(p.s) {
					return tok, false
				}
				cp, ok := parseHex4(p.s[p.i+2 : p.i+6])
				if !ok {
					return tok, false
				}
				if cp >= 0xD800 && cp <= 0xDBFF {
					if p.i+12 > len(p.s) || p.s[p.i+6] != '\\' || p.s[p.i+7] != 'u' {
						return tok, false
					}
					low, ok := parseHex4(p.s[p.i+8 : p.i+12])
					if !ok || low < 0xDC00 || low > 0xDFFF {
						return tok, false
					}
					scalar := rune(0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00))
					for _, b := range []byte(string(scalar)) {
						appendDecoded(&tok, b, p.i, p.i+12)
					}
					p.i += 12
				} else if cp >= 0xDC00 && cp <= 0xDFFF {
					return tok, false
				} else {
					for _, b := range []byte(string(rune(cp))) {
						appendDecoded(&tok, b, p.i, p.i+6)
					}
					p.i += 6
				}
			default:
				return tok, false
			}
			continue
		}
		if c < 0x20 {
			return tok, false
		}
		appendDecoded(&tok, c, p.i, p.i+1)
		p.i++
	}
}

// ---- JSON-aware complete-line scrub ---------------------------------------

func collectJSONLineIntervals(line string, scan *jsonLineScan, snap *snapshot) ([]matchInterval, scrubStatus) {
	intervals := make([]matchInterval, 0, 8)
	addSecret := func(start, end int) scrubStatus {
		if len(intervals) >= maxIntervals {
			return scrubOversize
		}
		intervals = append(intervals, matchInterval{start: start, end: end, secret: true})
		return scrubOK
	}
	// 2. Raw-line secret scan over the complete serialized line (keys and
	// structural punctuation included).
	for _, needle := range snap.scanNeedles {
		if needle == "" {
			continue
		}
		for searchPos := 0; searchPos < len(line); {
			idx := strings.Index(line[searchPos:], needle)
			if idx < 0 {
				break
			}
			rawStart := searchPos + idx
			rawEnd := rawStart + len(needle)
			start, end := expandRuneBounds(line, rawStart, rawEnd)
			if st := addSecret(start, end); st != scrubOK {
				return nil, st
			}
			searchPos = rawStart + 1
		}
	}
	// 3. Decoded JSON string-value intervals mapped to raw spans. Object keys
	// are never scanned by the pattern/decoded-value engine.
	for ti := range scan.tokens {
		tok := &scan.tokens[ti]
		if tok.isKey || len(tok.decoded) == 0 {
			continue
		}
		decoded := string(tok.decoded)
		mapRaw := func(dStart, dEnd int) (int, int) {
			if dStart < 0 {
				dStart = 0
			}
			if dEnd > len(decoded) {
				dEnd = len(decoded)
			}
			rs := int(tok.rawStart[dStart])
			re := int(tok.rawEnd[dEnd-1])
			return rs, re
		}
		for _, needle := range snap.scanNeedles {
			if needle == "" {
				continue
			}
			for searchPos := 0; searchPos < len(decoded); {
				idx := strings.Index(decoded[searchPos:], needle)
				if idx < 0 {
					break
				}
				dStartRaw := searchPos + idx
				dEndRaw := dStartRaw + len(needle)
				dStart, dEnd := expandRuneBounds(decoded, dStartRaw, dEndRaw)
				rs, re := mapRaw(dStart, dEnd)
				if st := addSecret(rs, re); st != scrubOK {
					return nil, st
				}
				searchPos = dStartRaw + 1
			}
		}
		for order, p := range snap.patterns {
			matches := p.re.FindAllStringIndex(decoded, -1)
			for _, m := range matches {
				if m[0] == m[1] {
					continue
				}
				if !patternMatchAllowed(p.name, decoded, m) {
					continue
				}
				dStart, dEnd := expandRuneBounds(decoded, m[0], m[1])
				rs, re := mapRaw(dStart, dEnd)
				if len(intervals) >= maxIntervals {
					return nil, scrubOversize
				}
				intervals = append(intervals, matchInterval{
					start:        rs,
					end:          re,
					patternName:  p.name,
					patternOrder: order,
					patternStart: rs,
				})
			}
		}
	}
	return intervals, scrubOK
}

func scrubJSONLineOnce(line string, scan *jsonLineScan, snap *snapshot) (string, scrubStatus) {
	intervals, st := collectJSONLineIntervals(line, scan, snap)
	if st != scrubOK {
		return "", st
	}
	if len(intervals) == 0 {
		return line, scrubOK
	}
	merged := mergeIntervals(intervals)
	out := replaceIntervals(line, merged)
	if len(out) > MaxEmitBytes {
		return "", scrubOversize
	}
	if !utf8.ValidString(out) {
		return "", scrubInvalidUTF8
	}
	return out, scrubOK
}

// ScrubJSONLine scrubs one serialized JSON line. Registered secrets are matched over the complete raw line
// (including key literals and structural punctuation) and over decoded JSON
// string values (with escape/surrogate span mapping back to raw coordinates);
// patterns scan decoded string values only, never object keys or JSON syntax.
// Both interval sets are merged once in raw coordinates (secret precedence;
// earliest pattern match then registration order). Replacements are fixed
// ASCII tokens inside string values, preserving JSON; a replacement that
// changes the JSON key/structural skeleton fails closed to
// [REDACTED:JSONInvalid]. Invalid UTF-8 returns [REDACTED:InvalidUTF8],
// oversize input [REDACTED:Oversize], malformed JSON/escapes/surrogates
// [REDACTED:JSONInvalid]. A bounded verification-only stability pass enforces
// ScrubJSONLine(ScrubJSONLine(x)) == ScrubJSONLine(x); instability fails
// closed to [REDACTED:Idempotence]. Fixed framework sentinels are fixed points.
func (r *Registry) ScrubJSONLine(line string) string {
	if !utf8.ValidString(line) {
		return sentinelInvalidUTF8
	}
	if len(line) > MaxEmitBytes {
		return sentinelOversize
	}
	snap := r.load()
	if isReservedToken(line, snap) {
		return line
	}
	scan, ok := parseJSONLine(line)
	if !ok {
		return sentinelJSONInvalid
	}
	cand, st := scrubJSONLineOnce(line, scan, snap)
	switch st {
	case scrubOversize:
		return sentinelOversize
	case scrubInvalidUTF8:
		return sentinelInvalidUTF8
	}
	if len(cand) > MaxEmitBytes {
		return sentinelOversize
	}
	if !utf8.ValidString(cand) {
		return sentinelInvalidUTF8
	}
	scan2, ok := parseJSONLine(cand)
	if !ok || scan2.skeleton != scan.skeleton || !json.Valid([]byte(cand)) {
		return sentinelJSONInvalid
	}
	if cand == line {
		return line
	}
	// Verification-only stability pass: no second replacement is emitted.
	verify, vst := scrubJSONLineOnce(cand, scan2, snap)
	if vst != scrubOK || verify != cand {
		return sentinelIdempotence
	}
	return cand
}
