//go:build windows

package browser

import "golang.org/x/sys/windows/registry"

var policyKeys = []struct {
	name string
	path string
}{
	{"Chrome", `SOFTWARE\Policies\Google\Chrome`},
	{"Edge", `SOFTWARE\Policies\Microsoft\Edge`},
	{"Brave", `SOFTWARE\Policies\BraveSoftware\Brave`},
}

// PasswordManagerPolicyWarning returns a short warning if a managed Windows
// browser policy forces the password manager on, or "" otherwise.
func PasswordManagerPolicyWarning() string {
	for _, root := range []registry.Key{registry.LOCAL_MACHINE, registry.CURRENT_USER} {
		for _, pk := range policyKeys {
			k, err := registry.OpenKey(root, pk.path, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			v, _, err := k.GetIntegerValue("PasswordManagerEnabled")
			_ = k.Close()
			if err == nil && v == 1 {
				return pk.name + " has a managed policy forcing its password manager on, so it may offer to save passwords during sign-in"
			}
		}
	}
	return ""
}
