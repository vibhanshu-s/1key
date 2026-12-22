//go:build !windows && !linux

package onekey

// ProtectProcess has no implementation on this OS (docs/SECURITY.md).
func ProtectProcess() error { return nil }

// ProtectMCP is ProtectProcess for `1key mcp`.
func ProtectMCP() error { return ProtectProcess() }
