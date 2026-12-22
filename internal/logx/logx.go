package logx

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"1api.local/core/internal/redaction"
)

// Level is a log severity. The zero value is LevelInfo; valid values are
// LevelDebug..LevelError (invalid values are rejected by New).
type Level int

const (
	LevelDebug Level = -1
	LevelInfo  Level = 0
	LevelWarn  Level = 1
	LevelError Level = 2
)

const (
	maxAttrs    = 32
	maxKeyBytes = 64

	sentinelLogError     = "[REDACTED:LogError]"
	sentinelOversize     = "[REDACTED:Oversize]"
	sentinelSensitiveKey = "[REDACTED:SensitiveKey]"
	sentinelKeyInvalid   = "[REDACTED:KeyInvalid]"
	sentinelDuplicateKey = "[REDACTED:DuplicateKey]"
	sentinelJSONInvalid  = "[REDACTED:JSONInvalid]"
	sentinelIdempotence  = "[REDACTED:Idempotence]"
	sentinelInvalidUTF8  = "[REDACTED:InvalidUTF8]"
)

var errInvalidLevel = errors.New("logx: invalid level")

// Options configures a Logger. Level zero means LevelInfo; Registry nil means
// redaction.Default(); Now nil means time.Now.
type Options struct {
	Level    Level
	Registry *redaction.Registry
	Now      func() time.Time
}

// Logger writes redacted JSON-lines records to a single writer. It is safe for
// concurrent use; render happens outside the logger mutex and only one bounded
// line write is serialized.
type Logger struct {
	w       io.Writer
	level   Level
	reg     *redaction.Registry
	now     func() time.Time
	marshal func(any) ([]byte, error)
	mu      sync.Mutex
}

// New validates opts.Level (-1..2) and returns a logger writing JSON-lines to
// w. A nil w is treated as io.Discard. Invalid options return a fixed error;
// New never panics.
func New(w io.Writer, opts Options) (*Logger, error) {
	if opts.Level < LevelDebug || opts.Level > LevelError {
		return nil, errInvalidLevel
	}
	if w == nil {
		w = io.Discard
	}
	reg := opts.Registry
	if reg == nil {
		reg = redaction.Default()
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &Logger{
		w:       w,
		level:   opts.Level,
		reg:     reg,
		now:     now,
		marshal: json.Marshal,
	}, nil
}

// Discard returns a non-nil logger writing to io.Discard.
func Discard() *Logger {
	l, _ := New(io.Discard, Options{})
	return l
}

// StdLogger returns a stdlib *log.Logger adapter routing each line through
// l.Error (message path redacted/scrubbed/bounded). On a nil *Logger it
// returns a non-nil discard logger.
func (l *Logger) StdLogger() *log.Logger {
	if l == nil {
		return log.New(io.Discard, "", 0)
	}
	return log.New(&stdWriter{l: l}, "", 0)
}

type stdWriter struct{ l *Logger }

func (w *stdWriter) Write(p []byte) (int, error) {
	if w == nil || w.l == nil {
		return len(p), nil
	}
	msg := strings.TrimRight(string(p), "\r\n")
	w.l.Error(msg)
	return len(p), nil
}

// Opaque attribute type: only the constructors below can create an Attr.
// The zero value has an empty key and is treated as KeyInvalid.
type Attr struct {
	key  string
	kind attrKind
	s    string
	b    bool
	i    int64
	u    uint64
	f    float64
	t    time.Time
	d    time.Duration
	v    any
}

type attrKind uint8

const (
	kindInvalid attrKind = iota
	kindString
	kindBool
	kindInt
	kindUint
	kindFloat
	kindTime
	kindDuration
	kindAny
)

// String returns a string attribute.
func String(key string, v string) Attr {
	return Attr{key: key, kind: kindString, s: v}
}

// Bool returns a bool attribute.
func Bool(key string, v bool) Attr {
	return Attr{key: key, kind: kindBool, b: v}
}

// Int returns an int64 attribute.
func Int(key string, v int64) Attr {
	return Attr{key: key, kind: kindInt, i: v}
}

// Uint returns a uint64 attribute.
func Uint(key string, v uint64) Attr {
	return Attr{key: key, kind: kindUint, u: v}
}

// Float returns a float64 attribute. NaN/+Inf/-Inf render as JSON strings
// "NaN"/"+Inf"/"-Inf".
func Float(key string, v float64) Attr {
	return Attr{key: key, kind: kindFloat, f: v}
}

// Time returns a time.Time attribute (rendered UTC RFC3339Nano).
func Time(key string, v time.Time) Attr {
	return Attr{key: key, kind: kindTime, t: v}
}

// Duration returns a time.Duration attribute.
func Duration(key string, d time.Duration) Attr {
	return Attr{key: key, kind: kindDuration, d: d}
}

// Any stores v and renders it only through redaction.RedactValue(v): exact
// dynamic type allowlist, opaque values become [REDACTED:<type>]. Methods
// (String/Error/Unwrap/Format/LogValue) are never called.
func Any(key string, v any) Attr {
	return Attr{key: key, kind: kindAny, v: v}
}

// Err is identical to Any(key, err): sealed 1Key error Redact() output or an
// opaque placeholder. It never calls Error/Unwrap/Format.
func Err(key string, err error) Attr {
	return Attr{key: key, kind: kindAny, v: err}
}

func (a Attr) exactValue() any {
	switch a.kind {
	case kindString:
		return a.s
	case kindBool:
		return a.b
	case kindInt:
		return a.i
	case kindUint:
		return a.u
	case kindFloat:
		return a.f
	case kindTime:
		return a.t
	case kindDuration:
		return a.d
	case kindAny:
		return a.v
	default:
		return nil
	}
}

// Debug emits a debug record when the logger level permits it.
func (l *Logger) Debug(msg string, attrs ...Attr) { l.log(LevelDebug, msg, attrs) }

// Info emits an info record when the logger level permits it.
func (l *Logger) Info(msg string, attrs ...Attr) { l.log(LevelInfo, msg, attrs) }

// Warn emits a warning record when the logger level permits it.
func (l *Logger) Warn(msg string, attrs ...Attr) { l.log(LevelWarn, msg, attrs) }

// Error emits an error record when the logger level permits it.
func (l *Logger) Error(msg string, attrs ...Attr) { l.log(LevelError, msg, attrs) }

func (l *Logger) log(level Level, msg string, attrs []Attr) {
	if l == nil || level < l.level {
		return
	}
	defer func() {
		if recover() != nil {
			l.writeFallback(level, sentinelLogError)
		}
	}()
	line, fallback := l.render(level, msg, attrs)
	if fallback != "" {
		l.writeFallback(level, fallback)
		return
	}
	data := make([]byte, len(line)+1)
	copy(data, line)
	data[len(line)] = '\n'
	_ = l.writeLocked(data)
}

func (l *Logger) registry() *redaction.Registry {
	if l.reg != nil {
		return l.reg
	}
	return redaction.Default()
}

func (l *Logger) writer() io.Writer {
	if l.w != nil {
		return l.w
	}
	return io.Discard
}

func (l *Logger) clock() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}

func (l *Logger) marshalFn() func(any) ([]byte, error) {
	if l.marshal != nil {
		return l.marshal
	}
	return json.Marshal
}

// writeLocked serializes one complete write under the logger mutex. Unlock is
// deferred so a panicking writer always releases the mutex.
func (l *Logger) writeLocked(data []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, err := l.writer().Write(data)
	return err
}

// writeFallback emits a fixed fallback record with no input content. It never
// re-panics or recurses; the fallback record itself passes ScrubJSONLine and
// validation; any panic/failure drops the record silently.
func (l *Logger) writeFallback(level Level, token string) {
	if l == nil {
		return
	}
	defer func() { _ = recover() }()
	now := l.clock().UTC().Format(time.RFC3339Nano)
	line := `{"time":"` + now + `","level":"` + levelToken(level) + `","msg":"` + token + `","attrs":{}}`
	line = l.registry().ScrubJSONLine(line)
	if !validFinalLine(line) {
		return
	}
	data := make([]byte, len(line)+1)
	copy(data, line)
	data[len(line)] = '\n'
	_ = l.writeLocked(data)
}

// validFinalLine reports whether line is a bounded, valid UTF-8 JSON object
// with the fixed logx schema and validated keys/values.
func validFinalLine(line string) bool {
	if !utf8.ValidString(line) || len(line) > redaction.MaxEmitBytes {
		return false
	}
	if !json.Valid([]byte(line)) {
		return false
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(line), &top); err != nil {
		return false
	}
	if len(top) != 4 {
		return false
	}
	for _, key := range []string{"time", "level", "msg", "attrs"} {
		if _, ok := top[key]; !ok {
			return false
		}
	}
	var timeStr, levelStr, msgStr string
	if err := json.Unmarshal(top["time"], &timeStr); err != nil {
		return false
	}
	if _, err := time.Parse(time.RFC3339Nano, timeStr); err != nil {
		return false
	}
	if err := json.Unmarshal(top["level"], &levelStr); err != nil {
		return false
	}
	switch levelStr {
	case "debug", "info", "warn", "error":
	default:
		return false
	}
	if err := json.Unmarshal(top["msg"], &msgStr); err != nil {
		return false
	}
	attrsRaw := strings.TrimSpace(string(top["attrs"]))
	if len(attrsRaw) == 0 || attrsRaw[0] != '{' {
		return false
	}
	var attrs map[string]string
	if err := json.Unmarshal(top["attrs"], &attrs); err != nil {
		return false
	}
	if len(attrs) > maxAttrs+1 {
		return false
	}
	for k := range attrs {
		if k == "logx_error" {
			continue
		}
		if !validKey(k) {
			return false
		}
	}
	return true
}

type renderedAttr struct {
	key   string
	value string
}

// render builds and final-line-scrubs one record without holding the logger
// mutex: per-field layer-1 RenderValue only (no per-value scrub),
// complete JSON serialization, one ScrubJSONLine pass, then UTF-8/JSON/key-
// schema/bounds validation. It returns a non-empty fallback token when the
// record must be replaced by a fixed fallback.
func (l *Logger) render(level Level, msg string, attrs []Attr) (string, string) {
	reg := l.registry()

	// Attribute-count budget: over-limit emits the Oversize fallback with no
	// partial attrs.
	if len(attrs) > maxAttrs {
		return "", sentinelOversize
	}

	msgOut := reg.RenderValue(msg)
	if len(msgOut) > redaction.MaxValueBytes {
		msgOut = sentinelOversize
	}

	rendered := make([]renderedAttr, 0, len(attrs)+1)
	seen := make(map[string]struct{}, len(attrs))
	invalidSeen := false
	duplicateSeen := false
	for _, a := range attrs {
		if !validKey(a.key) {
			invalidSeen = true
			continue
		}
		if _, dup := seen[a.key]; dup {
			duplicateSeen = true
			continue
		}
		seen[a.key] = struct{}{}
		var value string
		if reg.IsSensitiveKey(a.key) {
			// Total sensitive-key rule before layer 1: no Redact() call.
			value = sentinelSensitiveKey
		} else {
			value = reg.RenderValue(a.exactValue())
			if len(value) > redaction.MaxValueBytes {
				value = sentinelOversize
			}
		}
		rendered = append(rendered, renderedAttr{key: a.key, value: value})
	}
	if invalidSeen {
		rendered = append(rendered, renderedAttr{key: "logx_error", value: sentinelKeyInvalid})
	} else if duplicateSeen {
		rendered = append(rendered, renderedAttr{key: "logx_error", value: sentinelDuplicateKey})
	}

	now := l.clock().UTC().Format(time.RFC3339Nano)
	line, fallback := encodeRecord(l.marshalFn(), now, levelToken(level), msgOut, rendered)
	if fallback != "" {
		return "", fallback
	}
	// One complete-line JSON-aware scrub after serialization (no skeleton).
	line = reg.ScrubJSONLine(line)
	if line == sentinelOversize {
		return "", sentinelOversize
	}
	if !validFinalLine(line) {
		return "", sentinelLogError
	}
	return line, ""
}

func encodeRecord(marshal func(any) ([]byte, error), now, level, msg string, attrs []renderedAttr) (string, string) {
	buf := make([]byte, 0, 256)
	var err error
	appendString := func(s string) bool {
		b, mErr := marshal(s)
		if mErr != nil {
			err = mErr
			return false
		}
		buf = append(buf, b...)
		return true
	}

	buf = append(buf, `{"time":`...)
	if !appendString(now) {
		return "", sentinelLogError
	}
	buf = append(buf, `,"level":`...)
	if !appendString(level) {
		return "", sentinelLogError
	}
	buf = append(buf, `,"msg":`...)
	if !appendString(msg) {
		return "", sentinelLogError
	}
	buf = append(buf, `,"attrs":{`...)
	for i, a := range attrs {
		if i > 0 {
			buf = append(buf, ',')
		}
		if !appendString(a.key) {
			return "", sentinelLogError
		}
		buf = append(buf, ':')
		if !appendString(a.value) {
			return "", sentinelLogError
		}
	}
	buf = append(buf, "}}"...)
	if err != nil {
		return "", sentinelLogError
	}
	return string(buf), ""
}

func validKey(key string) bool {
	if len(key) < 1 || len(key) > maxKeyBytes {
		return false
	}
	if strings.HasPrefix(key, "logx_") {
		return false
	}
	c := key[0]
	if c < 'a' || c > 'z' {
		return false
	}
	for i := 1; i < len(key); i++ {
		c = key[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' {
			continue
		}
		return false
	}
	return true
}

func levelToken(level Level) string {
	switch level {
	case LevelDebug:
		return "debug"
	case LevelInfo:
		return "info"
	case LevelWarn:
		return "warn"
	case LevelError:
		return "error"
	default:
		return "error"
	}
}
