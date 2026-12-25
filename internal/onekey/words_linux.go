//go:build linux

package onekey

// 1Key for Linux has a menu in the terminal instead of a window (docs/LINUX.md).
const (
	sayAllow   = "allow it in the terminal where 1Key is open, or with `1key allow`"
	sayEnd     = "disconnect some in 1Key under Agents"
	sayUnlock  = "enter their passphrase in the terminal where 1Key is open, or with `1key unlock`"
	saySignIn  = "signing in to websites is not available in 1Key for Linux. Use a saved API key with api_request, or 1Key on Windows"
	sayDamaged = "Type `1key` in a terminal to restore a backup or start again; the damaged files are kept"
)
