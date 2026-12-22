package browser

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// A fresh sign-in profile tells Chrome not to offer to save passwords or
// autofill, so no "Save password?" bubble appears and nothing typed is kept.
func TestHardenProfileDisablesPasswordManager(t *testing.T) {
	dir := t.TempDir()
	hardenProfile(dir)
	b, err := os.ReadFile(filepath.Join(dir, "Default", "Preferences"))
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		CredSvc *bool `json:"credentials_enable_service"`
		Profile struct {
			PM   *bool `json:"password_manager_enabled"`
			Show *bool `json:"password_manager_allow_show_passwords"`
		} `json:"profile"`
	}
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatal(err)
	}
	if p.CredSvc == nil || *p.CredSvc || p.Profile.PM == nil || *p.Profile.PM || p.Profile.Show == nil || *p.Profile.Show {
		t.Fatalf("password manager not disabled: %s", b)
	}
}

func TestPasswordManagerPolicyWarningCallable(t *testing.T) {
	// Smoke test: returns "" on unmanaged machines or a descriptive warning.
	_ = PasswordManagerPolicyWarning()
}
