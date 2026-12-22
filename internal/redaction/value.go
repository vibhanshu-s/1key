package redaction

import (
	"reflect"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// RenderValue renders v using the deny-by-default allowlist as
// layer 1 only: untyped nil, exact built-in/time types, and non-nil dynamic
// values whose exact type satisfies sealed Redactable and the 1api.local/core
// concrete-type package check. Everything else becomes [REDACTED:<sanitized
// type>] without calling any method or walking any value. Pointers are never
// dereferenced. No layer-2 secret/pattern scrubbing is performed; callers
// scrub the complete rendered output exactly once (Scrub/ScrubJSONLine).
func (r *Registry) RenderValue(v any) string {
	return r.renderValueWithPkgPath(v, packagePathOf)
}

// RedactValue is Scrub(RenderValue(v)) for direct single-value use. Sealed
// Redact() output is never re-dispatched. Output larger than MaxValueBytes
// fails closed to [REDACTED:Oversize].
func (r *Registry) RedactValue(v any) string {
	out := r.RenderValue(v)
	out = r.Scrub(out)
	if len(out) > MaxValueBytes {
		return sentinelOversize
	}
	return out
}

// redactValueWithPkgPath is the original classification seam retained for
// existing tests; it renders layer 1 only (no scrub), like RenderValue.
func (r *Registry) redactValueWithPkgPath(v any, pathOf func(reflect.Type) string) string {
	return r.renderValueWithPkgPath(v, pathOf)
}

// renderValueWithPkgPath is the classification path with an injectable
// concrete-type package-path lookup. Production always passes packagePathOf;
// tests in this package use the seam to exercise an outside-1api.local/core
// concrete type without weakening the production check.
func (r *Registry) renderValueWithPkgPath(v any, pathOf func(reflect.Type) string) string {
	if v == nil {
		return sentinelNil
	}
	switch x := v.(type) {
	case string:
		return r.renderStringValue(x)
	case bool:
		if x {
			return "true"
		}
		return "false"
	case int:
		return strconv.FormatInt(int64(x), 10)
	case int8:
		return strconv.FormatInt(int64(x), 10)
	case int16:
		return strconv.FormatInt(int64(x), 10)
	case int32:
		return strconv.FormatInt(int64(x), 10)
	case int64:
		return strconv.FormatInt(x, 10)
	case uint:
		return strconv.FormatUint(uint64(x), 10)
	case uint8:
		return strconv.FormatUint(uint64(x), 10)
	case uint16:
		return strconv.FormatUint(uint64(x), 10)
	case uint32:
		return strconv.FormatUint(uint64(x), 10)
	case uint64:
		return strconv.FormatUint(x, 10)
	case float32:
		return renderFloat(float64(x), 32)
	case float64:
		return renderFloat(x, 64)
	case time.Time:
		return x.UTC().Format(time.RFC3339Nano)
	case time.Duration:
		return x.String()
	}

	// Step 3: non-nil dynamic value whose exact type (including pointer type)
	// satisfies sealed Redactable and passes the concrete-type package check.
	if red, ok := v.(Redactable); ok && !isNilDynamicValue(v) {
		t := reflect.TypeOf(v)
		pkgPath := ""
		if t != nil && pathOf != nil {
			pkgPath = pathOf(t)
		}
		if isCorePackagePath(pkgPath) {
			out, panicked := callRedact(red)
			if panicked {
				return sentinelRedactPanic
			}
			if !utf8.ValidString(out) {
				return sentinelRedactInvalid
			}
			if len(out) > MaxValueBytes {
				return sentinelRedactOversize
			}
			// Layer 1 only: output is never re-dispatched; layer-2 scrubbing
			// happens over the complete rendered output (RedactValue/Scrub).
			return out
		}
	}

	// Step 4: everything else, type metadata only.
	return placeholderFor(v)
}

// callRedact invokes Redact once with a panic guard; no panic value, type or
// stack is included in the result.
func callRedact(red Redactable) (out string, panicked bool) {
	defer func() {
		if recover() != nil {
			out = ""
			panicked = true
		}
	}()
	return red.Redact(), false
}

// isNilDynamicValue reports whether v is a typed-nil pointer/map/slice/func/
// chan/interface. Uses reflect kind/IsNil only (no dereference or walk).
func isNilDynamicValue(v any) bool {
	rv := reflect.ValueOf(v)
	if !rv.IsValid() {
		return true
	}
	switch rv.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Ptr, reflect.Slice:
		return rv.IsNil()
	default:
		return false
	}
}

// packagePathOf returns the concrete type's package path, unwrapping one
// pointer level. Type metadata only; no dereference.
func packagePathOf(t reflect.Type) string {
	if t == nil {
		return ""
	}
	if t.Kind() == reflect.Ptr {
		t = t.Elem()
	}
	return t.PkgPath()
}

// isCorePackagePath reports whether pkgPath is the 1api.local/core module or a
// package under it (exact boundary: 1api.local/coreevil is rejected).
func isCorePackagePath(pkgPath string) bool {
	return pkgPath == "1api.local/core" || strings.HasPrefix(pkgPath, "1api.local/core/")
}

// isCorePackageType implements the §2.3 concrete-type package check. A
// pointer's Elem type is checked. This is a module-layout check, not a sandbox.
func isCorePackageType(t reflect.Type) bool {
	return isCorePackagePath(packagePathOf(t))
}

// placeholderFor renders [REDACTED:<sanitized canonical type string>]. Only
// type metadata (reflect.Type.String) is inspected; no value data or methods.
func placeholderFor(v any) string {
	name := "unknown"
	if t := reflect.TypeOf(v); t != nil {
		name = sanitizeTypeString(t.String())
	}
	return "[REDACTED:" + name + "]"
}

// sanitizeTypeString retains printable ASCII 0x20-0x7E, replaces every other
// rune with '?', caps at 128 bytes and falls back to "unknown" when empty.
func sanitizeTypeString(s string) string {
	var b strings.Builder
	b.Grow(32)
	for _, r := range s {
		if b.Len() >= 128 {
			break
		}
		if r >= 0x20 && r <= 0x7e {
			b.WriteByte(byte(r))
		} else {
			b.WriteByte('?')
		}
	}
	out := b.String()
	if out == "" {
		return "unknown"
	}
	return out
}

// Package-level helpers use the process-wide Default registry.

// RenderValue renders v (layer 1 only) using the default registry.
func RenderValue(v any) string { return defaultRegistry.RenderValue(v) }

// RedactValue renders and scrubs v using the default registry.
func RedactValue(v any) string { return defaultRegistry.RedactValue(v) }

// SafePanicValue is exactly RedactValue: same allowlist, same placeholder
// rules; String/Error/Unwrap/LogValue are never called.
func (r *Registry) SafePanicValue(v any) string { return r.RedactValue(v) }

// SafePanicValue renders a recovered panic value using the default registry.
func SafePanicValue(v any) string { return defaultRegistry.RedactValue(v) }
