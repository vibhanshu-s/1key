//go:build linux

package onekey

// 1Key for Linux works in the terminal and has no window (docs/LINUX.md).
const (
	sayAllow   = "allow it with `1key allow` in a terminal"
	sayEnd     = "end some with `1key lock`"
	sayUnlock  = "run `1key unlock` in a terminal and enter their passphrase"
	saySignIn  = "signing in to websites is not available in 1Key for Linux. Use a saved API key with api_request, or 1Key on Windows"
	sayDamaged = "Put back a copy of the data folder (`1key status` shows where it is), or move that folder away and run `1key init` to start again"
)
