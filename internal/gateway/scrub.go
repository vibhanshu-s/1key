package gateway

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"html"
	"io"
	"net/url"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// ScrubMarker replaces any occurrence of the real key in upstream output.
const ScrubMarker = "[REDACTED-BY-1KEY]"

// markerFor returns a replacement marker that can never combine with
// neighbouring bytes (or contain) the secret, so a scrubbed stream provably
// contains no occurrence of the secret. ScrubMarker is used when it is safe:
// the secret does not occur in it, it does not occur in the secret, and no
// proper suffix of it is a prefix of the secret (or proper prefix a suffix).
// Otherwise the marker is a run of one byte that does not occur in the
// secret (found by FuzzScrubWriter: secret "]a" after "[REDACTED-BY-1KEY]").
func markerFor(secret []byte) []byte {
	m := []byte(ScrubMarker)
	safe := !bytes.Contains(m, secret) && !bytes.Contains(secret, m)
	for k := 1; safe && k < len(m) && k <= len(secret); k++ {
		if bytes.Equal(m[len(m)-k:], secret[:k]) || bytes.Equal(m[:k], secret[len(secret)-k:]) {
			safe = false
		}
	}
	if safe {
		return m
	}
	for _, c := range []byte("*#~^X0") {
		if bytes.IndexByte(secret, c) < 0 {
			return bytes.Repeat([]byte{c}, 12)
		}
	}
	for c := 1; c < 256; c++ {
		if bytes.IndexByte(secret, byte(c)) < 0 {
			return bytes.Repeat([]byte{byte(c)}, 12)
		}
	}
	return []byte{} // secret contains every byte value: drop occurrences entirely
}

// scrubNeedles returns every form of the key an upstream could echo back for
// this auth slot (basic/query styles leak encoded forms), or that an agent
// could get one to make of it. Each needle
// is scrubbed independently. Needles shorter than 4 bytes are skipped (they
// would mangle ordinary text; such a short secret is not a real key).
func scrubNeedles(secret []byte, slot AuthSlot) [][]byte {
	add := func(out [][]byte, b []byte) [][]byte {
		if len(b) < 4 {
			return out
		}
		for _, o := range out {
			if bytes.Equal(o, b) {
				return out
			}
		}
		return append(out, append([]byte(nil), b...))
	}
	out := add(nil, secret)
	withEscapes := func(out [][]byte, b []byte) [][]byte {
		out = add(out, b)
		for _, e := range []string{url.QueryEscape(string(b)), url.PathEscape(string(b))} {
			out = add(out, []byte(e))
			out = add(out, []byte(lowerHexEscapes(e))) // %2f as well as %2F
		}
		// As JSON writes it: some programs escape < > & and /, some do not.
		for _, escape := range []bool{true, false} {
			var j bytes.Buffer
			e := json.NewEncoder(&j)
			e.SetEscapeHTML(escape)
			if e.Encode(string(b)) != nil || j.Len() < 3 {
				continue
			}
			q := bytes.TrimSuffix(j.Bytes(), []byte("\n"))
			q = q[1 : len(q)-1]
			for _, v := range [][]byte{q, upperUnicodeEscapes(q)} {
				out = add(out, v)
				out = add(out, bytes.ReplaceAll(v, []byte("/"), []byte(`\/`)))
			}
		}
		// As a web page writes it.
		return add(out, []byte(html.EscapeString(string(b))))
	}
	plain := [][]byte{secret}
	if slot.Kind == "basic" {
		if i := bytes.IndexByte(secret, ':'); i >= 0 && len(secret)-i > 4 {
			plain = append(plain, secret[i+1:]) // the password alone
		}
	}
	for _, p := range plain {
		out = withEscapes(out, p)
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		out = withEscapes(out, []byte(enc.EncodeToString(secret)))
	}
	// Forms no provider has a reason to use, but an agent may ask one for.
	// Other letter case is the looseMatcher's work, for all forms.
	for _, p := range plain {
		out = add(out, hex.AppendEncode(nil, p))
		out = add(out, reversed(p))
		le, be := utf16Bytes(p)
		out = add(add(out, le), be)
	}
	return out
}

// reversed returns the characters of b in opposite order; bytes that are not
// text count as one character each.
func reversed(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for len(b) > 0 {
		_, n := utf8.DecodeLastRune(b)
		out = append(out, b[len(b)-n:]...)
		b = b[:len(b)-n]
	}
	return out
}

// utf16Bytes returns b as UTF-16 text, in both byte orders.
func utf16Bytes(b []byte) (le, be []byte) {
	for _, u := range utf16.Encode([]rune(string(b))) {
		le = binary.LittleEndian.AppendUint16(le, u)
		be = binary.BigEndian.AppendUint16(be, u)
	}
	return le, be
}

// upperUnicodeEscapes turns \u003c into \u003C.
func upperUnicodeEscapes(b []byte) []byte {
	b = append([]byte(nil), b...)
	for i := 0; i+5 < len(b); i++ {
		if b[i] == '\\' && b[i+1] == 'u' {
			copy(b[i+2:i+6], bytes.ToUpper(b[i+2:i+6]))
			i += 5
		} else if b[i] == '\\' {
			i++
		}
	}
	return b
}

// lowerHexEscapes lowercases the hex digits of %XX escapes.
func lowerHexEscapes(s string) string {
	b := []byte(s)
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' {
			for j := i + 1; j <= i+2; j++ {
				if b[j] >= 'A' && b[j] <= 'F' {
					b[j] += 'a' - 'A'
				}
			}
			i += 2
		}
	}
	return string(b)
}

// markerForAll returns one marker that is safe (per markerFor's rules) for
// every needle at once, so a marker inserted for one form can never combine
// into another form. Letter case is ignored, as looseMatcher does.
func markerForAll(needles [][]byte) []byte {
	m, small := []byte(ScrubMarker), lowerASCII([]byte(ScrubMarker))
	safe := true
	for _, n := range needles {
		n = lowerASCII(n)
		if !bytes.Equal(markerFor(n), m) || bytes.Contains(small, n) || bytes.Contains(n, small) {
			safe = false
			break
		}
	}
	if safe {
		return m
	}
	// Fallback: a run of one byte that occurs in NONE of the needles, so no
	// needle can overlap or contain the marker (found by FuzzMultiScrub).
	all := bytes.Join(needles, nil)
	all = append(all, lowerASCII(all)...)
	for _, c := range []byte("*#~^X0") {
		if bytes.IndexByte(all, lower(c)) < 0 {
			return bytes.Repeat([]byte{c}, 12)
		}
	}
	for c := 1; c < 256; c++ {
		if bytes.IndexByte(all, lower(byte(c))) < 0 {
			return bytes.Repeat([]byte{byte(c)}, 12)
		}
	}
	return []byte{}
}

func scrubStringNeedles(s string, needles [][]byte) string {
	m := string(markerForAll(needles))
	for _, n := range needles {
		if len(n) == 0 {
			continue
		}
		s = strings.ReplaceAll(s, string(n), m)
	}
	out, _ := newLooseMatcher(needles).replace([]byte(s), []byte(m), true)
	return string(out)
}

// newMultiScrubWriter chains one scrubWriter per needle, and a looseWriter
// for every other spelling of them.
func newMultiScrubWriter(w io.Writer, needles [][]byte) *multiScrub {
	marker := markerForAll(needles)
	m := &multiScrub{loose: &looseWriter{w: w, m: newLooseMatcher(needles), marker: marker}}
	var next io.Writer = m.loose
	for i := len(needles) - 1; i >= 0; i-- {
		sw := newScrubWriter(next, needles[i])
		sw.marker = marker
		m.chain = append([]*scrubWriter{sw}, m.chain...)
		next = sw
	}
	if len(m.chain) == 0 {
		m.chain = []*scrubWriter{newScrubWriter(next, nil)}
	}
	return m
}

type multiScrub struct {
	chain []*scrubWriter // chain[0] receives input
	loose *looseWriter
}

func (m *multiScrub) Write(p []byte) (int, error) { return m.chain[0].Write(p) }

func (m *multiScrub) flushSafe() error {
	for _, sw := range m.chain {
		if err := sw.flushSafe(); err != nil {
			return err
		}
	}
	return nil
}

func (m *multiScrub) Close() error {
	var first error
	for _, sw := range m.chain {
		if err := sw.Close(); err != nil && first == nil {
			first = err
		}
	}
	if err := m.loose.Close(); err != nil && first == nil {
		first = err
	}
	return first
}

// scrubWriter replaces every occurrence of secret in a byte stream, including
// occurrences split across Write calls. It holds back at most len(secret)-1
// bytes; flushSafe emits everything that can no longer be part of a match.
type scrubWriter struct {
	w      io.Writer
	secret []byte
	marker []byte
	buf    []byte
}

func newScrubWriter(w io.Writer, secret []byte) *scrubWriter {
	return &scrubWriter{w: w, secret: secret, marker: markerFor(secret)}
}

func (s *scrubWriter) Write(p []byte) (int, error) {
	s.buf = append(s.buf, p...)
	if len(s.secret) == 0 {
		return len(p), s.emit(len(s.buf))
	}
	// Replace complete matches in the buffer.
	if bytes.Contains(s.buf, s.secret) {
		s.buf = bytes.ReplaceAll(s.buf, s.secret, s.marker)
	}
	return len(p), nil
}

// flushSafe writes all bytes except a tail that could still begin a match.
func (s *scrubWriter) flushSafe() error {
	keep := len(s.secret) - 1
	if keep < 0 {
		keep = 0
	}
	// Only hold back the longest suffix that is a prefix of the secret.
	hold := 0
	for k := min(keep, len(s.buf)); k > 0; k-- {
		if bytes.Equal(s.buf[len(s.buf)-k:], s.secret[:k]) {
			hold = k
			break
		}
	}
	return s.emit(len(s.buf) - hold)
}

func (s *scrubWriter) emit(n int) error {
	if n <= 0 {
		return nil
	}
	_, err := s.w.Write(s.buf[:n])
	s.buf = append(s.buf[:0], s.buf[n:]...)
	return err
}

// Close flushes the remaining buffered bytes (no match is possible anymore).
func (s *scrubWriter) Close() error {
	err := s.emit(len(s.buf))
	for i := range s.buf {
		s.buf[i] = 0
	}
	s.buf = nil
	return err
}
