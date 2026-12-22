//go:build !windows

package browser

import (
	"encoding/json"
	"os"
	"path/filepath"
)

var policyDirs = []struct {
	name string
	dir  string
}{
	{"Chrome", "/etc/opt/chrome/policies/managed"},
	{"Chromium", "/etc/chromium/policies/managed"},
	{"Edge", "/etc/opt/edge/policies/managed"},
	{"Brave", "/etc/brave/policies/managed"},
}

// PasswordManagerPolicyWarning returns a short warning if a managed browser
// policy file forces the password manager on, or "" otherwise.
func PasswordManagerPolicyWarning() string {
	for _, pd := range policyDirs {
		entries, err := os.ReadDir(pd.dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
				continue
			}
			b, err := os.ReadFile(filepath.Join(pd.dir, e.Name()))
			if err != nil {
				continue
			}
			var p struct {
				Enabled *bool `json:"PasswordManagerEnabled"`
			}
			if json.Unmarshal(b, &p) == nil && p.Enabled != nil && *p.Enabled {
				return pd.name + " has a managed policy forcing its password manager on, so it may offer to save passwords during sign-in"
			}
		}
	}
	return ""
}
