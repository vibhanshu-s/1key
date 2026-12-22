//go:build linux

package onekey

import (
	"os"
	"path/filepath"
	"testing"
)

func TestXDGFolders(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("ONEKEY_HOME", "")
	data, conf := filepath.Join(home, "d"), filepath.Join(home, "c")
	for _, c := range []struct{ name, data, conf, wantData, wantConf string }{
		{"defaults", "", "", filepath.Join(home, ".local/share/1key"), filepath.Join(home, ".config/1key")},
		{"set", data, conf, filepath.Join(data, "1key"), filepath.Join(conf, "1key")},
		{"relative ones are ignored", "d", "c", filepath.Join(home, ".local/share/1key"), filepath.Join(home, ".config/1key")},
	} {
		t.Setenv("XDG_DATA_HOME", c.data)
		t.Setenv("XDG_CONFIG_HOME", c.conf)
		d, err := DefaultDataDir()
		if err != nil || d != c.wantData || configDir(d) != c.wantConf {
			t.Errorf("%s: %q, %q, %v", c.name, d, configDir(d), err)
		}
	}

	// ONEKEY_HOME keeps everything together.
	own := filepath.Join(home, "own")
	t.Setenv("ONEKEY_HOME", own)
	if d, err := DefaultDataDir(); err != nil || d != own || configDir(d) != own {
		t.Errorf("ONEKEY_HOME: %q, %q, %v", d, configDir(d), err)
	}
}

func TestSettingsAreKeptApartFromData(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, e := range []string{"ONEKEY_HOME", "XDG_DATA_HOME", "XDG_CONFIG_HOME"} {
		t.Setenv(e, "")
	}
	d, err := DefaultDataDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := ChangePort(d, 4790); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(home, ".config/1key/onekey.json"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("settings file: %v %v", st, err)
	}
	if exists(filepath.Join(d, "onekey.json")) {
		t.Error("a second settings file next to the data")
	}
	if cfg, err := LoadConfig(d); err != nil || cfg.ProxyPort != 4790 {
		t.Errorf("%+v %v", cfg, err)
	}
}

// A 1Key made by a build from before the move is still found.
func TestEarlierFolderIsStillUsed(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, e := range []string{"ONEKEY_HOME", "XDG_DATA_HOME", "XDG_CONFIG_HOME"} {
		t.Setenv(e, "")
	}
	old := filepath.Join(home, ".config/1key")
	if err := os.MkdirAll(old, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(old, DBFileName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if d, err := DefaultDataDir(); err != nil || d != old || configDir(d) != old {
		t.Fatalf("%q, %q, %v", d, configDir(d), err)
	}
	now := filepath.Join(home, ".local/share/1key")
	if err := os.MkdirAll(now, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(now, DBFileName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if d, _ := DefaultDataDir(); d != now {
		t.Fatalf("two of them: %q", d)
	}
}
