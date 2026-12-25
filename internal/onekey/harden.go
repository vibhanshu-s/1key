package onekey

import (
	"os"
	"runtime/debug"
	"strings"
)

// Variables that change how a Go program itself behaves. Any program of the
// user can set them for all others. SSL_CERT_FILE and SSL_CERT_DIR name the
// certificates it trusts: with one of its own, whoever controls the network
// could read what 1Key sends to a provider, saved key included. GODEBUG brings
// back weak encryption, and GOTRACEBACK makes a crash save the memory to a file.
var riskyVars = []string{"SSL_CERT_FILE", "SSL_CERT_DIR", "GODEBUG", "GOTRACEBACK"}

// CleanEnv takes those variables out of this process and returns them, for
// programs of the user that 1Key starts. Call it before any connection.
func CleanEnv() (removed []string) {
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		for _, r := range riskyVars {
			if strings.EqualFold(name, r) {
				removed = append(removed, kv)
				_ = os.Unsetenv(name)
			}
		}
	}
	debug.SetTraceback("single")
	return removed
}
