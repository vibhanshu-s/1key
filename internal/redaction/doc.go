// Package redaction keeps secrets out of log lines and error messages.
//
// RenderValue is the first layer: only simple built-in types and types that
// implement Redactable inside this module are shown. Everything else becomes
// "[REDACTED:<type>]" and none of its methods is called, no pointer followed.
//
// Scrub (plain text) and ScrubJSONLine (one JSON line) are the second layer.
// They remove every registered secret, as it is and in base64, hex, URL and JSON
// spelling, and texts that look like a key. Overlapping matches are merged and
// replaced once. A second pass checks that nothing more would change; if it
// would, the whole line is withheld. So Scrub(Scrub(x)) == Scrub(x). Lines over
// MaxEmitBytes, invalid UTF-8, invalid JSON and matches in JSON keys are withheld
// as a whole too. Secrets shorter than 8 bytes match only as they are.
//
// Sprintf, Errorf and SafeError build messages that are already clean.
//
// The registry of secrets is replaced as a whole at each change, so reading it
// needs no lock. A secret or pattern that matches one of the markers is refused.
//
// Not covered: secrets nobody registered, split over several lines, shortened,
// compressed or encrypted; text that does not pass through here; what the Go
// runtime prints in a crash; memory. Text that looks like a marker in the input
// is not trusted, and callers must not trust it either.
package redaction
