package canary

import "testing"

// TestPlaceholderIsObviousNonSecret guards that the scaffold placeholder is
// clearly labelled as non-secret and contains no credential-like structure.
func TestPlaceholderIsObviousNonSecret(t *testing.T) {
	if PlaceholderToken == "" {
		t.Fatal("PlaceholderToken must not be empty")
	}
	const marker = "NOT-A-REAL-SECRET"
	if !contains(PlaceholderToken, marker) {
		t.Fatalf("PlaceholderToken must contain %q so it is obviously not a secret", marker)
	}
	c := NewPlaceholder("smoke-test")
	if c.Label != "smoke-test" || c.Value != PlaceholderToken {
		t.Fatalf("NewPlaceholder returned %+v", c)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
