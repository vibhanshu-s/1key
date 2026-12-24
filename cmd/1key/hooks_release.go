//go:build !onekey_e2e

package main

import (
	"os"
	"time"

	"1api.local/core/internal/browser"
	"1api.local/core/internal/gateway"
)

// e2eBuild reports whether this binary was built with the onekey_e2e tag.
// Release builds never are: there is no way to redirect upstream traffic or
// trust extra certificates in a release binary.
const e2eBuild = false

const idleCheck = 5 * time.Second

func idleLimit(d time.Duration) time.Duration { return d }
func backupDir() (string, error)              { return documentsBackupDir() }

func userHome() (string, error) { return os.UserHomeDir() }

func applyTestHooks(*gateway.ProxyOptions) {}
func noteTestLink(func() string)           {}
func applyBrowserHooks(*browser.Options)   {}
func applyWindowHooks(*browser.Options)    {}

func headless() bool { return false }
