package onekey

import (
	"crypto/tls"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"1api.local/core/internal/mockupstream"
)

// TestTrustHelper connects as 1Key does: with the certificates of the system.
func TestTrustHelper(t *testing.T) {
	addr := os.Getenv("ONEKEY_TRUST_ADDR")
	if addr == "" {
		t.Skip("helper only")
	}
	if os.Getenv("ONEKEY_TRUST_CLEAN") != "" && len(CleanEnv()) != 2 {
		os.Exit(3)
	}
	c, err := tls.Dial("tcp", addr, &tls.Config{ServerName: "api.openai.com"})
	if err != nil {
		os.Exit(1)
	}
	c.Close()
	os.Exit(0)
}

// A program that names its own certificates in SSL_CERT_FILE, and has the
// network, must not be able to read what 1Key sends to a provider.
func TestNobodyElseChoosesCertificates(t *testing.T) {
	up, err := mockupstream.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, up.CAPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	try := func(clean string) error {
		cmd := exec.Command(os.Args[0], "-test.run=^TestTrustHelper$")
		cmd.Env = append(os.Environ(), "ONEKEY_TRUST_ADDR="+up.Addr(), "ONEKEY_TRUST_CLEAN="+clean, "SSL_CERT_FILE="+ca, "GOTRACEBACK=single")
		return cmd.Run()
	}
	if err := try(""); err != nil {
		t.Fatalf("control: the variable has no effect here, so this test proves nothing: %v", err)
	}
	if ee, ok := try("1").(*exec.ExitError); !ok || ee.ExitCode() != 1 {
		t.Fatal("a certificate that another program chose was accepted")
	}
}

func TestCleanEnv(t *testing.T) {
	for _, n := range riskyVars {
		t.Setenv(n, "x")
	}
	t.Setenv("ONEKEY_OTHER", "stays")
	if got := CleanEnv(); len(got) != len(riskyVars) {
		t.Fatalf("taken out: %q", got)
	}
	for _, n := range riskyVars {
		if v, ok := os.LookupEnv(n); ok {
			t.Errorf("%s is still %q", n, v)
		}
	}
	if os.Getenv("ONEKEY_OTHER") != "stays" {
		t.Error("something else was taken out")
	}
}
