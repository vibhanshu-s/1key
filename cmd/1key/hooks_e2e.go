//go:build onekey_e2e

package main

// TEST-ONLY hooks compiled only with -tags onekey_e2e (never in dist/). They
// let the end-to-end tests point the proxy at a local mock TLS upstream.

import (
	"crypto/x509"
	"errors"
	"os"
	"time"

	"1api.local/core/internal/browser"
	"1api.local/core/internal/gateway"
)

const e2eBuild = true

// The terminal-only 1Key of Linux can be tested on any system.
func init() {
	if os.Getenv("ONEKEY_E2E_TERMINAL") != "" {
		desktop = false
	}
}

const idleCheck = 200 * time.Millisecond

// idleLimit makes a minute last a second.
func idleLimit(d time.Duration) time.Duration { return d / 60 }

func backupDir() (string, error) {
	if d := os.Getenv("ONEKEY_E2E_BACKUPS"); d != "" {
		return d, nil
	}
	return "", errors.New("no backup folder for this test")
}

// userHome is where the settings of coding agents are: never the real ones.
func userHome() (string, error) {
	if d := os.Getenv("ONEKEY_E2E_USERHOME"); d != "" {
		return d, nil
	}
	return "", errors.New("no home folder for this test")
}

// mockAddr stands in for the whole internet. A test that forgets to set it
// reaches nothing, never a real provider.
func mockAddr() string {
	if a := os.Getenv("ONEKEY_E2E_UPSTREAM_ADDR"); a != "" {
		return a
	}
	return "127.0.0.1:1"
}

func applyTestHooks(o *gateway.ProxyOptions) {
	if f := os.Getenv("ONEKEY_E2E_CA_FILE"); f != "" {
		if pem, err := os.ReadFile(f); err == nil {
			pool := x509.NewCertPool()
			pool.AppendCertsFromPEM(pem)
			o.RootCAs = pool
		}
	}
	o.DialOverride = func(string) (string, bool) { return mockAddr(), true }
}

// applyBrowserHooks sends every website of the sign-in browser to the local
// mock, whose test certificate is accepted.
func applyBrowserHooks(o *browser.Options) {
	o.ExtraArgs = append(o.ExtraArgs, "--host-resolver-rules=MAP * "+mockAddr(), "--ignore-certificate-errors")
	o.Headless = os.Getenv("ONEKEY_E2E_HEADLESS") != ""
}

// headless: no console windows on the screen of whoever runs the tests.
func headless() bool { return os.Getenv("ONEKEY_E2E_HEADLESS") != "" }

func applyWindowHooks(o *browser.Options) { o.Headless = os.Getenv("ONEKEY_E2E_HEADLESS") != "" }

// noteTestLink gives the tests a second page of their own.
func noteTestLink(link func() string) {
	if f := os.Getenv("ONEKEY_E2E_LINK_FILE"); f != "" {
		_ = os.WriteFile(f, []byte(link()), 0o600)
	}
}
