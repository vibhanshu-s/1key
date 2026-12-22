// Package canary makes marked, worthless secrets for tests, and finds them
// again in any output, as they are or encoded. Only tests use it.
package canary

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"1api.local/core/internal/redaction"
)

// PlaceholderToken is an obvious non-secret placeholder for tests that need a
// canary-shaped string. It is deliberately marked as NOT a real secret and
// must never be treated as a credential.
const PlaceholderToken = "1API-CANARY-PLACEHOLDER-NOT-A-REAL-SECRET"

const (
	notRealMarker    = "NOT-REAL"
	maxLabelLen      = 24
	minEncodedBytes  = 8
	registeredPrefix = "vlt11-canary"
	patternedPrefix  = "1API-CANARY"
	unregisteredPfx  = "vlt11-unregistered"
)

// Kind records how a canary is expected to be recognized by redaction.
type Kind string

const (
	// KindPlaceholder is the legacy obvious placeholder value.
	KindPlaceholder Kind = "placeholder"
	// KindRegistered is an application-registered canary matched by exact
	// registered secret NEEDLES (raw and recognized encodings).
	KindRegistered Kind = "registered"
	// KindPatterned matches a built-in redaction pattern (canary_token) even
	// without explicit registration.
	KindPatterned Kind = "patterned"
	// KindUnregistered is neither registered nor matching a built-in pattern;
	// it is used only for negative controls documenting non-guarantees or for
	// opaque values that must be placeholders regardless of registration.
	KindUnregistered Kind = "unregistered"
)

// Canary describes a seeded test-only canary value.
type Canary struct {
	// Label identifies where the canary was seeded (diagnostic only, never a secret).
	Label string
	// Value is a test-only canary placeholder; never populate it with a real credential.
	Value string
	// Kind classifies how the canary is expected to be detected.
	Kind Kind
}

// NewPlaceholder returns a Canary carrying the obvious non-secret placeholder
// value. It performs no cryptography and is not a security control.
func NewPlaceholder(label string) Canary {
	return Canary{Label: label, Value: PlaceholderToken, Kind: KindPlaceholder}
}

var randFallbackCounter uint64

// randomHex returns n random bytes hex-encoded (2n hex chars). If the system
// random source fails (not expected on supported platforms), it falls back to
// a process-unique counter/time value so uniqueness is retained for tests.
func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err == nil {
		return hex.EncodeToString(b)
	}
	var tmp [16]byte
	v := atomic.AddUint64(&randFallbackCounter, 1)
	now := uint64(time.Now().UnixNano())
	for i := 0; i < 8; i++ {
		tmp[i] = byte(v >> (8 * i))
		tmp[8+i] = byte(now >> (8 * i))
	}
	if n > len(tmp) {
		n = len(tmp)
	}
	return hex.EncodeToString(tmp[:n])
}

func sanitizeLabel(label string) string {
	var b strings.Builder
	for _, r := range label {
		if b.Len() >= maxLabelLen {
			break
		}
		switch {
		case r >= 'a' && r <= 'z',
			r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9',
			r == '_' || r == '.' || r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "x"
	}
	return out
}

func newUniqueCanary(label string, kind Kind, prefix string) Canary {
	value := prefix + "-" + notRealMarker + "-" + sanitizeLabel(label) + "-" + randomHex(8)
	return Canary{Label: label, Value: value, Kind: kind}
}

// NewRegistered returns a unique test-only canary that does not match any
// built-in pattern and should be registered by the caller with Register.
func NewRegistered(label string) Canary {
	return newUniqueCanary(label, KindRegistered, registeredPrefix)
}

// NewPatterned returns a unique test-only canary that matches the built-in
// canary_token pattern even without explicit registration.
func NewPatterned(label string) Canary {
	return newUniqueCanary(label, KindPatterned, patternedPrefix)
}

// NewUnregistered returns a unique test-only canary that is neither registered
// nor matched by a built-in pattern. Use only for negative controls or for
// opaque-value injections that must be placeholders without registration.
func NewUnregistered(label string) Canary {
	return newUniqueCanary(label, KindUnregistered, unregisteredPfx)
}

// Register registers the canary value as a secret on reg (nil means
// redaction.Default()). The caller is responsible for Unregister cleanup.
func Register(reg *redaction.Registry, c Canary) error {
	if reg == nil {
		reg = redaction.Default()
	}
	return reg.RegisterSecretString(c.Value)
}

// Unregister removes the canary value from reg (nil means redaction.Default()).
func Unregister(reg *redaction.Registry, c Canary) bool {
	if reg == nil {
		reg = redaction.Default()
	}
	return reg.UnregisterSecretString(c.Value)
}

// EncodedForm is one representation of a canary that the harness scans for.
type EncodedForm struct {
	Name  string
	Value string
}

// Forms returns the canary's raw and recognized encoded representations
// (JSON-escaped, URL percent, base64 standard/raw/URL-safe, hex lower/upper)
// consistent with the redaction encoding set. Forms shorter
// than minEncodedBytes use raw matching only, mirroring redaction bounds.
// Duplicate values are emitted once under the first form name.
func (c Canary) Forms() []EncodedForm {
	if c.Value == "" {
		return nil
	}
	forms := make([]EncodedForm, 0, 13)
	seen := make(map[string]struct{}, 13)
	add := func(name, value string) {
		if value == "" {
			return
		}
		if _, dup := seen[value]; dup {
			return
		}
		seen[value] = struct{}{}
		forms = append(forms, EncodedForm{Name: name, Value: value})
	}

	add("raw", c.Value)
	if len(c.Value) < minEncodedBytes || !utf8.ValidString(c.Value) {
		return forms
	}

	add("json", jsonEscape(c.Value, false, false))
	add("json_upper", jsonEscape(c.Value, false, true))
	add("json_html", jsonEscape(c.Value, true, false))
	add("json_html_upper", jsonEscape(c.Value, true, true))

	add("percent", percentEncode(c.Value, false))
	add("percent_upper", percentEncode(c.Value, true))

	rawBytes := []byte(c.Value)
	add("base64", base64.StdEncoding.EncodeToString(rawBytes))
	add("base64_raw", base64.RawStdEncoding.EncodeToString(rawBytes))
	add("base64_url", base64.URLEncoding.EncodeToString(rawBytes))
	add("base64_url_raw", base64.RawURLEncoding.EncodeToString(rawBytes))

	hx := hex.EncodeToString(rawBytes)
	add("hex", hx)
	add("hex_upper", strings.ToUpper(hx))

	return forms
}

func jsonEscape(s string, htmlSafe, upperHex bool) string {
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
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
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
		case '<', '>', '&', '\u2028', '\u2029':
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

func percentEncode(s string, upper bool) string {
	const lowerDigits = "0123456789abcdef"
	const upperDigits = "0123456789ABCDEF"
	digits := lowerDigits
	if upper {
		digits = upperDigits
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(digits[c>>4])
		b.WriteByte(digits[c&0xf])
	}
	return b.String()
}

// Leak describes a detected canary leak without echoing the canary value.
type Leak struct {
	Surface string
	Label   string
	Form    string
}

func (l Leak) String() string {
	return "surface=" + l.Surface + " canary=" + l.Label + " form=" + l.Form
}

// ScanText scans one 1API-produced output string for any of the canaries in
// raw or recognized encoded form. A non-empty result means a leak was found.
func ScanText(surface, text string, canaries ...Canary) []Leak {
	if surface == "" {
		surface = "unspecified"
	}
	var leaks []Leak
	for _, c := range canaries {
		if c.Value == "" {
			continue
		}
		for _, form := range c.Forms() {
			if strings.Contains(text, form.Value) {
				leaks = append(leaks, Leak{Surface: surface, Label: c.Label, Form: form.Name})
				break
			}
		}
	}
	return leaks
}

// SurfaceOutput is a captured output string for one named 1Key surface.
type SurfaceOutput struct {
	Surface string
	Text    string
}

// ScanOutputs scans all captured surface outputs for leaks and returns every
// leak found across all surfaces.
func ScanOutputs(outputs []SurfaceOutput, canaries ...Canary) []Leak {
	var leaks []Leak
	for _, out := range outputs {
		leaks = append(leaks, ScanText(out.Surface, out.Text, canaries...)...)
	}
	return leaks
}
