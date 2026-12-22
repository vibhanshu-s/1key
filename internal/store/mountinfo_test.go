package store

import (
	"strings"
	"testing"
)

func TestParseLinuxMountInfo(t *testing.T) {
	t.Run("equal mountpoint length last mount wins", func(t *testing.T) {
		input := strings.Join([]string{
			"1 0 8:1 / / rw - ext4 /dev/sda1 rw",
			"2 0 0:1 / / rw - nfs4 server:/export rw",
		}, "\n")
		got, ok := parseLinuxMountInfo(strings.NewReader(input), "/var/lib/1api/1api.db")
		if !ok || got != "nfs4" {
			t.Fatalf("parseLinuxMountInfo = (%q, %v), want (nfs4, true)", got, ok)
		}
	})

	t.Run("equal mountpoint length last local override wins", func(t *testing.T) {
		input := strings.Join([]string{
			"1 0 0:1 / / rw - nfs4 server:/export rw",
			"2 0 8:1 / / rw - ext4 /dev/sda1 rw",
		}, "\n")
		got, ok := parseLinuxMountInfo(strings.NewReader(input), "/var/lib/1api/1api.db")
		if !ok || got != "ext4" {
			t.Fatalf("parseLinuxMountInfo = (%q, %v), want (ext4, true)", got, ok)
		}
	})

	t.Run("longest mountpoint prefix wins", func(t *testing.T) {
		input := strings.Join([]string{
			"1 0 8:1 / / rw - ext4 /dev/sda1 rw",
			"2 0 0:2 / /mnt rw - tmpfs tmpfs rw",
			"3 0 0:3 / /mnt/data rw - nfs4 server:/data rw",
		}, "\n")
		got, ok := parseLinuxMountInfo(strings.NewReader(input), "/mnt/data/1api/1api.db")
		if !ok || got != "nfs4" {
			t.Fatalf("parseLinuxMountInfo = (%q, %v), want (nfs4, true)", got, ok)
		}
	})

	t.Run("escaped mountpoint", func(t *testing.T) {
		input := "1 0 8:1 / /mnt/my\\040data rw - cifs //server/share rw\n"
		got, ok := parseLinuxMountInfo(strings.NewReader(input), "/mnt/my data/1api.db")
		if !ok || got != "cifs" {
			t.Fatalf("parseLinuxMountInfo = (%q, %v), want (cifs, true)", got, ok)
		}
	})

	t.Run("malformed lines ignored", func(t *testing.T) {
		got, ok := parseLinuxMountInfo(strings.NewReader("garbage\n-\n"), "/x")
		if ok || got != "" {
			t.Fatalf("parseLinuxMountInfo = (%q, %v), want (\"\", false)", got, ok)
		}
	})
}

func TestPathWithin(t *testing.T) {
	cases := []struct {
		path       string
		mountPoint string
		want       bool
	}{
		{"/a/b", "/a/b", true},
		{"/a/b/c", "/a/b", true},
		{"/a", "/", true},
		{"/a/bc", "/a/b", false},
		{"/a", "/b", false},
		{"/", "/", true},
	}
	for _, tc := range cases {
		if got := pathWithin(tc.path, tc.mountPoint); got != tc.want {
			t.Errorf("pathWithin(%q, %q) = %v, want %v", tc.path, tc.mountPoint, got, tc.want)
		}
	}
}

func TestUnescapeMountInfo(t *testing.T) {
	cases := map[string]string{
		`/mnt/data`:          "/mnt/data",
		`/mnt/my\040data`:    "/mnt/my data",
		`/mnt/tab\011here`:   "/mnt/tab\there",
		`/mnt/back\134slash`: `/mnt/back\slash`,
		`/mnt/invalid\04x`:   `/mnt/invalid\04x`,
	}
	for input, want := range cases {
		if got := unescapeMountInfo(input); got != want {
			t.Errorf("unescapeMountInfo(%q) = %q, want %q", input, got, want)
		}
	}
}
