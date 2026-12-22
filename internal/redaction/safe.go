package redaction

import (
	"strconv"
	"unicode/utf8"
)

// Proposal bounds (not fixed security parameters).
const (
	// MaxValueBytes bounds a single rendered value or message. Oversize values
	// fail closed whole to [REDACTED:Oversize] and are never partially emitted.
	MaxValueBytes = 4096
	// MaxEmitBytes bounds Scrub input/output and final serialized records.
	MaxEmitBytes = 8192
)

// Exact framework sentinel tokens.
const (
	sentinelNil            = "[REDACTED:nil]"
	sentinelInvalidUTF8    = "[REDACTED:InvalidUTF8]"
	sentinelOversize       = "[REDACTED:Oversize]"
	sentinelFormatError    = "[REDACTED:FormatError]"
	sentinelSensitiveKey   = "[REDACTED:SensitiveKey]"
	sentinelSecret         = "[REDACTED:SECRET]"
	sentinelUnimplemented  = "[REDACTED:Unimplemented]"
	sentinelRedactPanic    = "[REDACTED:RedactPanic]"
	sentinelRedactOversize = "[REDACTED:RedactOversize]"
	sentinelRedactInvalid  = "[REDACTED:RedactInvalid]"
	sentinelLogError       = "[REDACTED:LogError]"
	sentinelKeyInvalid     = "[REDACTED:KeyInvalid]"
	sentinelDuplicateKey   = "[REDACTED:DuplicateKey]"
	sentinelSlogGroup      = "[REDACTED:slog.group]"
	sentinelJSONInvalid    = "[REDACTED:JSONInvalid]"
	sentinelIdempotence    = "[REDACTED:Idempotence]"
)

// fixedReservedTokens is the enumerable fixed sentinel set R.
var fixedReservedTokens = []string{
	sentinelNil,
	sentinelInvalidUTF8,
	sentinelOversize,
	sentinelFormatError,
	sentinelSensitiveKey,
	sentinelSecret,
	sentinelUnimplemented,
	sentinelRedactPanic,
	sentinelRedactOversize,
	sentinelRedactInvalid,
	sentinelLogError,
	sentinelKeyInvalid,
	sentinelDuplicateKey,
	sentinelSlogGroup,
	sentinelJSONInvalid,
	sentinelIdempotence,
}

// Redactable is satisfied only by 1Key types that opt into rendering.
// Contract: pure, fast, non-blocking; must not return raw secrets; must not
// call RedactValue/SafePanicValue on itself or any cyclic reference.
type Redactable interface {
	Redact() string
	is1APIRedactable()
}

// Sealed is embedded by 1Key types implementing Redactable. Embedding promotes
// is1APIRedactable; the embedding type overrides Redact.
type Sealed struct{}

func (Sealed) is1APIRedactable() {}

// Redact is the fail-closed default if a type embeds Sealed without
// overriding Redact.
func (Sealed) Redact() string { return sentinelUnimplemented }

// SafeError is a sealed 1Key error holding only a validated code and a
// bounded, UTF-8-validated, scrubbed message. It never wraps arbitrary errors
// or values and deliberately implements no Unwrap/Is/As.
type SafeError struct {
	Sealed
	code string
	msg  string
}

// Redact returns "<code>: <message>", or "<code>" when the message is empty.
// A nil or zero-value SafeError (empty/invalid code) fails closed to
// [REDACTED:Unimplemented] instead of returning empty text.
func (e *SafeError) Redact() string {
	if e == nil || !validSafeErrorCode(e.code) {
		return sentinelUnimplemented
	}
	if e.msg == "" {
		return e.code
	}
	return e.code + ": " + e.msg
}

// Error returns the same safe text as Redact.
func (e *SafeError) Error() string { return e.Redact() }

// NewSafeError validates code against [A-Z0-9_.-]{1,64} and stores only the
// safe code plus a bounded, UTF-8-validated, layer-2-scrubbed message using
// the default registry. Raw input is never echoed on failure.
func NewSafeError(code, message string) *SafeError {
	return newSafeErrorWith(Default(), code, message)
}

func validSafeErrorCode(code string) bool {
	if len(code) < 1 || len(code) > 64 {
		return false
	}
	for i := 0; i < len(code); i++ {
		c := code[i]
		switch {
		case c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9':
		case c == '_' || c == '.' || c == '-':
		default:
			return false
		}
	}
	return true
}

func newSafeErrorWith(reg *Registry, code, message string) *SafeError {
	if !validSafeErrorCode(code) {
		return &SafeError{code: "ERROR", msg: sentinelFormatError}
	}
	msg := message
	switch {
	case !utf8.ValidString(msg):
		msg = sentinelInvalidUTF8
	case len(msg) > MaxValueBytes:
		msg = sentinelOversize
	default:
		if reg == nil {
			reg = Default()
		}
		msg = reg.Scrub(msg)
		if len(msg) > MaxValueBytes {
			msg = sentinelOversize
		}
	}
	return &SafeError{code: code, msg: msg}
}

// renderStringValue renders an allowlisted exact string value (layer 1 only:
// UTF-8/size validation, no layer-2 scrub).
func (r *Registry) renderStringValue(s string) string {
	if !utf8.ValidString(s) {
		return sentinelInvalidUTF8
	}
	if len(s) > MaxValueBytes {
		return sentinelOversize
	}
	return s
}

// renderExactFloat renders exact float32/float64 canonically (NaN/+Inf/-Inf
// included) using shortest representation.
func renderFloat(v float64, bits int) string {
	return strconv.FormatFloat(v, 'g', -1, bits)
}
