package browser

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"1api.local/core/internal/mockupstream"
)

// Every installed browser talks to the website and to nobody else. By
// themselves Chrome, Edge and Brave all call home; Edge even sends the
// addresses of the pages it opens.
func TestBrowserTalksOnlyToTheWebsite(t *testing.T) {
	found := 0
	for _, exe := range candidates() {
		if _, err := os.Stat(exe); err != nil {
			continue
		}
		found++
		t.Run(filepath.Base(exe), func(t *testing.T) {
			t.Parallel()
			up, err := mockupstream.Start()
			if err != nil {
				t.Fatal(err)
			}
			defer up.Close()
			b, err := Launch(Options{Exe: exe, ProfileDir: filepath.Join(t.TempDir(), "p"), Headless: true, ExtraArgs: []string{"--host-resolver-rules=MAP * " + up.Addr(), "--ignore-certificate-errors"}})
			if err != nil {
				t.Fatal(err)
			}
			defer closeBrowser(t, b)
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			p, err := b.NewPage(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := p.SignIn(ctx, Login{URL: "https://api.example.test/login", Username: "me", Password: "FAKE-password"}); err != nil {
				t.Fatal(err)
			}
			time.Sleep(12 * time.Second) // some came only after a while
			seen := false
			for _, r := range up.Requests() {
				seen = seen || r.Path == "/check"
				if r.Host != "api.example.test" {
					t.Errorf("the browser asked %s for %s", r.Host, r.Path)
				}
			}
			if !seen {
				t.Error("not signed in")
			}
		})
	}
	if found == 0 {
		t.Skip("no Chromium browser installed")
	}
}
