// Package logx is the only way 1Key writes log lines.
//
// Each record is one JSON object (time, level, msg, attrs) for one writer. A
// value with a sensitive name is replaced; every other value goes through
// redaction.RenderValue; then the finished line goes once through
// redaction.ScrubJSONLine and is checked. A record that does not pass is
// replaced by a fixed one without any input. Errors of the writer drop the
// record. All methods work on a nil *Logger and do nothing there.
//
// Text that looks like "[REDACTED:...]" in the input is not trusted.
//
// internal/archtest checks that no other package logs or prints. That is a rule
// about the source, not a sandbox: this package and redaction may import "log",
// and what libraries or a crash of the Go runtime print is not covered.
package logx
