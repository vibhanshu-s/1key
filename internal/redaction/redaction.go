package redaction

import (
	"bytes"
	"errors"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
)

// Pinned proposal bounds (not fixed security parameters).
const (
	maxSecretBytes        = 1 << 20 // 1 MiB per registered secret
	maxRegisteredSecrets  = 4096
	maxPatterns           = 256
	maxPatternLength      = 8192
	maxIntervals          = MaxEmitBytes // 8192 interval cap before fail-closed Oversize
	maxNeedlesPerSecret   = 16
	maxNeedlesTotal       = 16384
	minEncodedSecretBytes = 8
)

// secretEntry stores a registered secret and its deduplicated match needles (raw plus recognized encodings).
type secretEntry struct {
	raw     []byte
	needles []string
}

// snapshot is an immutable registry view published via atomic.Pointer.
type snapshot struct {
	secrets     []secretEntry
	patterns    []patternEntry
	sensitive   map[string]struct{}
	scanNeedles []string // all secret needles, deduplicated, longest-first
}

// Registry holds registered secret values, compiled secret patterns and
// sensitive field names, and scrubs them from 1API-produced output. Readers load an immutable copy-on-write snapshot lock-free; writers
// serialize under mu and publish a new snapshot.
type Registry struct {
	mu   sync.Mutex
	snap atomic.Pointer[snapshot]
}

var (
	baseSensitiveKeys = defaultSensitiveKeys()
	basePatterns      = defaultPatternEntries()
	baseSnapshot      = &snapshot{patterns: basePatterns, sensitive: baseSensitiveKeys}
)

func newSnapshot() *snapshot {
	sens := make(map[string]struct{}, len(baseSensitiveKeys))
	for k := range baseSensitiveKeys {
		sens[k] = struct{}{}
	}
	pats := make([]patternEntry, len(basePatterns))
	copy(pats, basePatterns)
	return &snapshot{patterns: pats, sensitive: sens}
}

// New returns a Registry with the built-in secret/canary patterns and
// sensitive field names registered, and no secret values.
func New() *Registry {
	r := &Registry{}
	r.snap.Store(newSnapshot())
	return r
}

// defaultRegistry backs the package-level helper functions.
var defaultRegistry = New()

// Default returns the process-wide default Registry.
func Default() *Registry { return defaultRegistry }

func (r *Registry) load() *snapshot {
	if r != nil {
		if s := r.snap.Load(); s != nil {
			return s
		}
	}
	return baseSnapshot
}

func totalNeedles(s *snapshot) int {
	if s == nil {
		return 0
	}
	n := len(s.patterns)
	for _, sec := range s.secrets {
		n += len(sec.needles)
	}
	return n
}

// RegisterSecretBytes copies a secret value into the registry so later
// scrubbing removes every occurrence (raw plus recognized encodings).
// Empty secrets, secrets whose needles are substrings of reserved framework
// tokens, and registrations exceeding the pinned needle bounds are rejected.
// Duplicate values are ignored. Returned errors never include the secret.
func (r *Registry) RegisterSecretBytes(secret []byte) error {
	if len(secret) == 0 {
		return errors.New("redaction: empty secret rejected")
	}
	if len(secret) > maxSecretBytes {
		return errors.New("redaction: secret exceeds maximum size")
	}
	needles := generateSecretNeedles(secret)
	if len(needles) > maxNeedlesPerSecret {
		return errors.New("redaction: secret needle limit exceeded")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	cur := r.load()
	for _, existing := range cur.secrets {
		if bytes.Equal(existing.raw, secret) {
			return nil
		}
	}
	if len(cur.secrets) >= maxRegisteredSecrets {
		return errors.New("redaction: secret registry limit reached")
	}
	for _, needle := range needles {
		if needleSubstringOfReserved(needle, cur, "") {
			return errors.New("redaction: secret rejected (reserved token match)")
		}
	}
	if totalNeedles(cur)+len(needles) > maxNeedlesTotal {
		return errors.New("redaction: secret needle registry limit reached")
	}
	cp := make([]byte, len(secret))
	copy(cp, secret)
	entry := secretEntry{raw: cp, needles: needles}
	next := &snapshot{
		secrets:     make([]secretEntry, len(cur.secrets)+1),
		patterns:    cur.patterns,
		sensitive:   cur.sensitive,
		scanNeedles: mergeScanNeedles(cur.scanNeedles, needles),
	}
	copy(next.secrets, cur.secrets)
	next.secrets[len(cur.secrets)] = entry
	r.snap.Store(next)
	return nil
}

// RegisterSecretString registers a string secret. Go strings cannot be wiped;
// prefer RegisterSecretBytes for secret material where possible.
func (r *Registry) RegisterSecretString(secret string) error {
	b := []byte(secret)
	defer Wipe(b)
	return r.RegisterSecretBytes(b)
}

// UnregisterSecretBytes removes a previously registered secret. It reports
// whether the secret was found. Because snapshots are immutable and readers
// are lock-free, the removed buffer is released to the GC rather than wiped
// in place (wiping would race with in-flight readers holding an old snapshot).
func (r *Registry) UnregisterSecretBytes(secret []byte) bool {
	if len(secret) == 0 {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	cur := r.load()
	for i, existing := range cur.secrets {
		if bytes.Equal(existing.raw, secret) {
			remaining := make([]secretEntry, 0, len(cur.secrets)-1)
			remaining = append(remaining, cur.secrets[:i]...)
			remaining = append(remaining, cur.secrets[i+1:]...)
			next := &snapshot{
				secrets:     remaining,
				patterns:    cur.patterns,
				sensitive:   cur.sensitive,
				scanNeedles: buildScanNeedles(remaining),
			}
			r.snap.Store(next)
			return true
		}
	}
	return false
}

// UnregisterSecretString removes a string secret. See RegisterSecretString.
func (r *Registry) UnregisterSecretString(secret string) bool {
	b := []byte(secret)
	defer Wipe(b)
	return r.UnregisterSecretBytes(b)
}

// SecretCount returns the number of registered secret values.
func (r *Registry) SecretCount() int { return len(r.load().secrets) }

// Clear removes all registered secret values. Built-in and custom patterns and
// sensitive field names are retained.
func (r *Registry) Clear() {
	r.mu.Lock()
	defer r.mu.Unlock()
	cur := r.load()
	r.snap.Store(&snapshot{patterns: cur.patterns, sensitive: cur.sensitive})
}

// Close removes registered secret values. It implements io.Closer for
// shutdown; the registry remains usable afterwards.
func (r *Registry) Close() error {
	r.Clear()
	return nil
}

func validPatternName(name string) bool {
	if len(name) < 1 || len(name) > 32 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'A' && c <= 'Z':
		case c >= 'a' && c <= 'z':
		case c >= '0' && c <= '9':
		case c == '_' || c == '.' || c == '-':
		default:
			return false
		}
	}
	return true
}

// RegisterPattern adds a custom detection regexp under a validated static name
// ([A-Za-z0-9_.-]{1,32}). Go regexp (RE2) syntax is required; patterns that
// match the empty string or yield zero-width matches are rejected. Patterns
// that match any reserved framework token, or whose token is matched by an
// existing pattern or contains an existing registered secret needle, are
// rejected. Errors never echo the pattern text or name.
func (r *Registry) RegisterPattern(name, expr string) error {
	if !validPatternName(name) {
		return errors.New("redaction: invalid pattern name")
	}
	if strings.TrimSpace(expr) == "" {
		return errors.New("redaction: empty pattern rejected")
	}
	if len(expr) > maxPatternLength {
		return errors.New("redaction: pattern exceeds maximum length")
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return errors.New("redaction: invalid pattern")
	}
	if re.MatchString("") || hasZeroWidthMatch(re) {
		return errors.New("redaction: pattern matches empty/zero-width text")
	}
	newToken := patternToken(name)
	r.mu.Lock()
	defer r.mu.Unlock()
	cur := r.load()
	if len(cur.patterns) >= maxPatterns {
		return errors.New("redaction: pattern registry limit reached")
	}
	if totalNeedles(cur)+1 > maxNeedlesTotal {
		return errors.New("redaction: pattern registry needle limit reached")
	}
	// New pattern must not match any fixed reserved token, any existing
	// pattern token, or its own pattern token.
	if patternMatchesReserved(re, cur, newToken) {
		return errors.New("redaction: pattern rejected (reserved token match)")
	}
	// Existing patterns must not match the new pattern token.
	for _, p := range cur.patterns {
		if p.re.MatchString(newToken) {
			return errors.New("redaction: pattern rejected (reserved token match)")
		}
	}
	// Existing registered secret needles must not be substrings of the new
	// pattern token.
	for _, sec := range cur.secrets {
		for _, needle := range sec.needles {
			if needle != "" && strings.Contains(newToken, needle) {
				return errors.New("redaction: pattern rejected (reserved token match)")
			}
		}
	}
	entry := compilePatternEntry(name, re)
	next := &snapshot{
		secrets:     cur.secrets,
		patterns:    make([]patternEntry, len(cur.patterns)+1),
		sensitive:   cur.sensitive,
		scanNeedles: cur.scanNeedles,
	}
	copy(next.patterns, cur.patterns)
	next.patterns[len(cur.patterns)] = entry
	r.snap.Store(next)
	return nil
}

// AddSensitiveKey adds a structured field/attribute name whose value is always
// replaced regardless of content. Matching ignores case and separators.
func (r *Registry) AddSensitiveKey(key string) {
	norm := normalizeKey(key)
	if norm == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	cur := r.load()
	if _, exists := cur.sensitive[norm]; exists {
		return
	}
	nextSensitive := make(map[string]struct{}, len(cur.sensitive)+1)
	for k := range cur.sensitive {
		nextSensitive[k] = struct{}{}
	}
	nextSensitive[norm] = struct{}{}
	r.snap.Store(&snapshot{
		secrets:     cur.secrets,
		patterns:    cur.patterns,
		sensitive:   nextSensitive,
		scanNeedles: cur.scanNeedles,
	})
}

// IsSensitiveKey reports whether key matches the registry's sensitive-key
// policy (built-in keys plus AddSensitiveKey additions). It reads the
// immutable snapshot without locking.
func (r *Registry) IsSensitiveKey(key string) bool {
	return isSensitiveKeySet(r.load().sensitive, key)
}

// IsSensitiveKey reports whether key matches the default registry's
// sensitive-key policy.
func IsSensitiveKey(key string) bool { return defaultRegistry.IsSensitiveKey(key) }

// hasZeroWidthMatch reports whether re matches an empty span on any probe
// input (zero-width positions such as word boundaries).
func hasZeroWidthMatch(re *regexp.Regexp) bool {
	probes := []string{"", "a", "a b", "\n", "abc_123", "foo bar baz", "0"}
	for _, probe := range probes {
		for _, m := range re.FindAllStringIndex(probe, -1) {
			if m[0] == m[1] {
				return true
			}
		}
	}
	return false
}

// Wipe best-effort zeroes a byte slice. Go cannot guarantee compiler-resistant
// zeroization; this is defence in depth, not a hard guarantee.
func Wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

// Sprintf formats using only %% and %s over arguments rendered with
// RenderValue (layer 1 only), then applies one complete-output Scrub.
// Unknown verbs, malformed directives or arg-count mismatches fail closed to
// [REDACTED:FormatError]; no Go fmt diagnostics are produced.
func (r *Registry) Sprintf(format string, args ...any) string {
	var b strings.Builder
	b.Grow(len(format))
	argIdx := 0
	for i := 0; i < len(format); i++ {
		c := format[i]
		if c != '%' {
			b.WriteByte(c)
			continue
		}
		if i+1 >= len(format) {
			return sentinelFormatError
		}
		i++
		switch format[i] {
		case '%':
			b.WriteByte('%')
		case 's':
			if argIdx >= len(args) {
				return sentinelFormatError
			}
			b.WriteString(r.RenderValue(args[argIdx]))
			argIdx++
		default:
			return sentinelFormatError
		}
		if b.Len() > MaxEmitBytes {
			return sentinelOversize
		}
	}
	if argIdx != len(args) {
		return sentinelFormatError
	}
	if b.Len() > MaxEmitBytes {
		return sentinelOversize
	}
	return r.Scrub(b.String())
}

// Sprintf formats using the default registry.
func Sprintf(format string, args ...any) string { return defaultRegistry.Sprintf(format, args...) }

// Errorf builds a safe message via Sprintf and returns a sealed *SafeError
// holding only the validated code and redacted message.
func (r *Registry) Errorf(code, format string, args ...any) error {
	return newSafeErrorWith(r, code, r.Sprintf(format, args...))
}

// Errorf builds a sealed *SafeError using the default registry.
func Errorf(code, format string, args ...any) error {
	return defaultRegistry.Errorf(code, format, args...)
}

// RegisterSecretBytes registers a secret value on the default registry.
func RegisterSecretBytes(secret []byte) error { return defaultRegistry.RegisterSecretBytes(secret) }

// RegisterSecretString registers a string secret on the default registry.
func RegisterSecretString(secret string) error { return defaultRegistry.RegisterSecretString(secret) }
