//go:build !onekey_e2e

package main

import (
	"os"
	"time"

	"1api.local/core/internal/browser"
	"1api.local/core/internal/gateway"
	"1api.local/core/internal/onekey"
)

// e2eBuild reports whether this binary was built with the onekey_e2e tag.
// Release builds never are: there is no way to redirect upstream traffic or
// trust extra certificates in a release binary.
const e2eBuild = false

const idleCheck = 5 * time.Second

// updateLook is how often 1Key looks whether a day has passed.
const updateLook = time.Minute

func idleLimit(d time.Duration) time.Duration { return d }
func backupDir() (string, error)              { return documentsBackupDir() }

func userHome() (string, error) { return os.UserHomeDir() }

func applyTestHooks(*gateway.ProxyOptions) {}
func noteTestLink(func() string)           {}
func applyBrowserHooks(*browser.Options)   {}
func applyWindowHooks(*browser.Options)    {}

func headless() bool { return false }

func copyPrivately(text string, keep time.Duration) error  { return onekey.CopyPrivately(text, keep) }
func clipboardHolds(text string, clear bool) (bool, error) { return onekey.ClipboardHolds(text, clear) }

func agentsMayOpen() bool              { return true }
func userAgrees(msg string) bool       { return askUser(msg) }
func updateKey() string                { return onekey.UpdateKey }
func applyUpdateHooks(*onekey.Updater) {}
