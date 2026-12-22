package gateway

import (
	"html"
	"io"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// Web frameworks spell the same text differently: + can come back as \u002B,
// &#43;, &plus; or %2B, and any other character too. Listing all spellings of a
// key is impossible, so looseMatcher reads text the other way round: it decodes
// one character at a time, in whatever spelling it has, and compares the
// result with the key. Spellings inside one another (\\u002B, &amp;quot;,
// %252B) are followed up to maxNested deep. Capital and small letters (A to Z)
// count as the same: a key in other letter case is all but the key.
type looseMatcher struct {
	secrets [][]byte
	first   [256]bool // bytes a match can start with
}

const (
	maxNested = 8
	maxDigits = 10 // of a numeric entity, leading zeros included
	maxEntity = 32 // letters of a named entity
)

// newLooseMatcher keeps the needles that are not merely another spelling of
// one before them.
func newLooseMatcher(needles [][]byte) *looseMatcher {
	m := &looseMatcher{}
	for _, n := range needles {
		if len(n) == 0 {
			continue
		}
		if end, _ := m.match(n, 0, true); end == len(n) {
			continue
		}
		m.secrets = append(m.secrets, n)
		m.first['\\'], m.first['%'], m.first['&'] = true, true, true
		m.first[n[0]], m.first[lower(n[0])] = true, true
		if c := lower(n[0]); c >= 'a' && c <= 'z' {
			m.first[c-'a'+'A'] = true
		}
	}
	return m
}

// match returns where a secret starting at b[at] ends (0: none starts there).
// more reports that only further input can tell; it is never set when final.
func (m *looseMatcher) match(b []byte, at int, final bool) (end int, more bool) {
	if at >= len(b) || !m.first[b[at]] {
		return 0, false
	}
	c := lower(b[at])
	escape := c == '\\' || c == '%' || c == '&'
	for _, s := range m.secrets {
		if !escape && c != lower(s[0]) {
			continue
		}
		e, mo := matchLoose(b, at, s, final)
		if e > end {
			end = e
		}
		more = more || mo
	}
	return end, more
}

type loosePos struct{ secret, text int }

func matchLoose(b []byte, at int, secret []byte, final bool) (end int, more bool) {
	var seenBuf, todoBuf [8]loosePos
	seen, todo := seenBuf[:0], append(todoBuf[:0], loosePos{0, at})
	for len(todo) > 0 {
		p := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if p.secret == len(secret) {
			end = max(end, p.text)
			continue
		}
		if p.text == len(b) {
			more = more || !final
			continue
		}
		before := len(todo)
		tok, next := b[p.text:p.text+1], p.text+1
		var tmp [utf8.UTFMax]byte
		for range maxNested {
			if hasPrefixFold(secret[p.secret:], tok) {
				todo = append(todo, loosePos{p.secret + len(tok), next})
			}
			t, n, mo := unescape(tmp[:0], tok[0], b[next:], final)
			more = more || mo
			if n == 0 {
				break
			}
			tok, next = t, next+n
		}
		// Different ways of reading rarely meet again; when they do, once
		// is enough.
		if len(todo) > before+1 || len(seen) > 0 {
			kept := todo[:before]
			for _, q := range todo[before:] {
				dup := false
				for _, x := range seen {
					dup = dup || x == q
				}
				if !dup {
					seen = append(seen, q)
					kept = append(kept, q)
				}
			}
			todo = kept
			if len(seen) > 64 { // only those near the current place matter
				seen = append(seen[:0], seen[len(seen)-32:]...)
			}
		}
	}
	return end, more
}

// unescape reads the rest of an escape that began with lead and returns the
// text it stands for and its length (0: not an escape).
func unescape(dst []byte, lead byte, b []byte, final bool) (tok []byte, n int, more bool) {
	short := func(want int) bool { return len(b) < want && !final }
	switch lead {
	case '%':
		if v, ok := hexValue(b, 2); ok {
			return append(dst, byte(v)), 2, false
		}
		return nil, 0, short(2) && allHex(b)
	case '\\':
		if len(b) == 0 {
			return nil, 0, !final
		}
		width := 0
		switch b[0] {
		case 'x':
			width = 2
		case 'u':
			width = 4
		case 'U':
			width = 8
		default:
			if c := b[0]; c > ' ' && c < 0x7f && !isAlnum(c) {
				return append(dst, c), 1, false
			}
			return nil, 0, false
		}
		if b[0] == 'u' && len(b) > 1 && b[1] == '{' {
			i := 2
			for i < len(b) && i < 2+maxDigits && isHex(b[i]) {
				i++
			}
			if i == len(b) {
				return nil, 0, !final
			}
			if v, ok := hexValue(b[2:], i-2); ok && b[i] == '}' {
				return appendRune(dst, v), i + 1, false
			}
			return nil, 0, false
		}
		v, ok := hexValue(b[1:], width)
		if !ok {
			return nil, 0, short(1+width) && allHex(b[1:])
		}
		if width == 2 {
			return appendRune(dst, v), 3, false
		}
		if width == 4 && v >= 0xd800 && v < 0xdc00 { // half of a pair
			rest := b[5:]
			if len(rest) < 6 {
				return nil, 0, !final
			}
			if lo, ok := hexValue(rest[2:], 4); ok && rest[0] == '\\' && rest[1] == 'u' {
				return utf8.AppendRune(dst, utf16.DecodeRune(rune(v), rune(lo))), 11, false
			}
			return nil, 0, false
		}
		return appendRune(dst, v), 1 + width, false
	case '&':
		if len(b) == 0 {
			return nil, 0, !final
		}
		if b[0] != '#' {
			i := 0
			for i < len(b) && i < maxEntity && isAlnum(b[i]) {
				i++
			}
			if i == len(b) && i < maxEntity {
				return nil, 0, !final
			}
			if i == 0 || i == len(b) || b[i] != ';' {
				return nil, 0, false
			}
			name := "&" + string(b[:i+1])
			if s := html.UnescapeString(name); s != name && len(s) <= utf8.UTFMax && s[len(s)-1] != ';' {
				return append(dst, s...), i + 1, false
			}
			return nil, 0, false
		}
		i, base, digit := 1, 10, func(c byte) bool { return c >= '0' && c <= '9' }
		if len(b) > 1 && b[1]|0x20 == 'x' {
			i, base, digit = 2, 16, isHex
		}
		from := i
		for i < len(b) && i < from+maxDigits && digit(b[i]) {
			i++
		}
		if i == len(b) && !final {
			return nil, 0, true
		}
		v, err := strconv.ParseUint(string(b[from:i]), base, 32)
		if err != nil {
			return nil, 0, false
		}
		if i < len(b) && b[i] == ';' {
			i++
		}
		return appendRune(dst, v), i, false
	}
	return nil, 0, false
}

func appendRune(dst []byte, v uint64) []byte {
	if v > utf8.MaxRune {
		v = utf8.RuneError
	}
	return utf8.AppendRune(dst, rune(v))
}

// lower changes only A to Z. Other letters are left alone: a match may begin
// or end inside their bytes.
func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c | 0x20
	}
	return c
}

func lowerASCII(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		out[i] = lower(c)
	}
	return out
}

func hasPrefixFold(b, prefix []byte) bool {
	if len(b) < len(prefix) {
		return false
	}
	for i, c := range prefix {
		if lower(b[i]) != lower(c) {
			return false
		}
	}
	return true
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c|0x20 >= 'a' && c|0x20 <= 'f'
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c|0x20 >= 'a' && c|0x20 <= 'z'
}

func allHex(b []byte) bool {
	for _, c := range b {
		if !isHex(c) {
			return false
		}
	}
	return true
}

func hexValue(b []byte, n int) (uint64, bool) {
	if n == 0 || len(b) < n || !allHex(b[:n]) {
		return 0, false
	}
	v, err := strconv.ParseUint(string(b[:n]), 16, 64)
	return v, err == nil
}

// looseWriter replaces every secret in a stream, however it is spelled. It
// passes on at once whatever cannot be part of one.
type looseWriter struct {
	w      io.Writer
	m      *looseMatcher
	marker []byte
	buf    []byte
}

func (l *looseWriter) Write(p []byte) (int, error) {
	l.buf = append(l.buf, p...)
	return len(p), l.pass(false)
}

func (l *looseWriter) pass(final bool) error {
	out, rest := l.m.replace(l.buf, l.marker, final)
	var err error
	if len(out) > 0 {
		_, err = l.w.Write(out)
	}
	l.buf = append(l.buf[:0], rest...)
	return err
}

func (l *looseWriter) Close() error {
	err := l.pass(true)
	clear(l.buf[:cap(l.buf)])
	l.buf = nil
	return err
}

// replace returns b with the secrets replaced, and the tail that further input
// may still turn into one.
func (m *looseMatcher) replace(b, marker []byte, final bool) (out, rest []byte) {
	from := 0 // not yet in out
	for at := 0; at < len(b); {
		end, more := m.match(b, at, final)
		switch {
		case more: // possibly a longer one than the one that ends here
			return append(out, b[from:at]...), b[at:]
		case end > 0:
			out = append(append(out, b[from:at]...), marker...)
			at, from = end, end
		default:
			at++
		}
	}
	return append(out, b[from:]...), nil
}
