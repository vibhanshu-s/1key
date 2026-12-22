//go:build windows

package browser

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// The sweep that runs all the time and the one before a password is typed
// must not get in each other's way.
func TestSweepsAtTheSameTime(t *testing.T) {
	if shared == nil {
		t.Skip("no Chromium browser installed")
	}
	b, err := Launch(Options{ProfileDir: filepath.Join(t.TempDir(), "p"), Headless: true})
	if err != nil {
		t.Fatal(err)
	}
	defer closeBrowser(t, b)
	for round := 0; round < 15; round++ {
		p, err := b.NewPage(t.Context()) // new threads and processes to close
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := b.Shield(); err != nil {
					t.Errorf("round %d: %v", round, err)
				}
			}()
		}
		wg.Wait()
		p.Close()
	}
}

// Close waits while another program, such as a virus scanner, still has a file
// of the folder open, and says so when it could not delete the folder.
func TestCloseWaitsForTheFolder(t *testing.T) {
	if shared == nil {
		t.Skip("no Chromium browser installed")
	}
	for _, c := range []struct {
		name string
		hold time.Duration // 0: until Close has answered, however long that takes
		gone bool
	}{{"3s", 3 * time.Second, true}, {"for longer", 0, false}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			dir := filepath.Join(t.TempDir(), "p")
			b, err := Launch(Options{ProfileDir: dir, Headless: true})
			if err != nil {
				t.Fatal(err)
			}
			f := filepath.Join(dir, "held")
			if err := os.WriteFile(f, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			n, _ := windows.UTF16PtrFromString(f)
			h, err := windows.CreateFile(n, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			release := sync.OnceFunc(func() { _ = windows.CloseHandle(h) })
			defer release()
			if c.hold > 0 {
				time.AfterFunc(c.hold, release)
			}
			if got := b.Close(); got != c.gone {
				t.Errorf("Close reported %v", got)
			}
			if _, err := os.Stat(dir); os.IsNotExist(err) != c.gone {
				t.Errorf("folder: %v", err)
			}
		})
	}
}

func TestLaunchFailsWithoutItsSettings(t *testing.T) {
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := hardenProfile(f); err == nil {
		t.Error("settings that turn off the password manager were not written, and nobody said so")
	}
}
