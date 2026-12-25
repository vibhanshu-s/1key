package onekey

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// DefaultProxyPort is the loopback port the proxy listens on unless changed
// at init. It must be stable because project .env files embed it.
const DefaultProxyPort = 4777

// Config is the non-secret per-install configuration (onekey.json).
type Config struct {
	ProxyPort int `json:"proxy_port"`
	// LockMinutes without use before the app locks. 0, the default: it stays
	// open until the computer restarts. Negative: until its window is closed.
	LockMinutes    int       `json:"lock_minutes,omitempty"`
	LastBackup     time.Time `json:"last_backup,omitzero"`
	LastBackupSize int64     `json:"last_backup_size,omitempty"`
	Projects       []Project `json:"projects,omitempty"` // only a list: it gives no access
	Updates        string    `json:"updates,omitempty"`  // "on": look for new versions daily; "off"; empty: not asked yet
}

// LockAfter is how long the app may stay open unused; zero means for ever.
func (c Config) LockAfter() time.Duration {
	return time.Duration(max(0, min(c.LockMinutes, 24*60))) * time.Minute
}

func configPath(dir string) string { return filepath.Join(configDir(dir), "onekey.json") }

// LoadConfig reads onekey.json. What is missing or damaged gets its default.
func LoadConfig(dir string) (Config, error) {
	cfg := Config{ProxyPort: DefaultProxyPort}
	b, err := os.ReadFile(configPath(dir))
	if errors.Is(err, fs.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return cfg, errors.New("could not read onekey.json in the 1Key data directory")
	}
	if json.Unmarshal(b, &cfg) != nil {
		cfg = Config{ProxyPort: DefaultProxyPort} // damaged: it holds nothing that must stop 1Key
	}
	if cfg.ProxyPort < 1024 || cfg.ProxyPort > 65535 {
		cfg.ProxyPort = DefaultProxyPort
	}
	return cfg, nil
}

// SaveConfig writes onekey.json.
func SaveConfig(dir string, cfg Config) error {
	b, _ := json.MarshalIndent(cfg, "", "  ")
	if d := configDir(dir); d != dir {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return errors.New("could not create the 1Key settings folder " + d + "; check permissions or set ONEKEY_HOME")
		}
	}
	return writeDataFileAtomic(configPath(dir), append(b, '\n'), 0o600)
}

// ChangePort saves another proxy port, in a data folder that may be new.
func ChangePort(dir string, port int) error {
	if foreignDataDir(dir) {
		return ErrForeignDataDir
	}
	if err := checkOwnDataDir(dir); err != nil {
		return err
	}
	cfg, err := LoadConfig(dir)
	if err != nil {
		return err
	}
	cfg.ProxyPort = port
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return errors.New("could not create the 1Key data directory; check permissions or set ONEKEY_HOME")
	}
	return SaveConfig(dir, cfg)
}

// RunInfo describes a running `1key run` process. The file is created 0600
// in the data directory and removed on exit. The control token lets the
// local CLI (same user) manage the running process; it never grants access
// to real keys (there is no read path).
type RunInfo struct {
	PID          int    `json:"pid"`
	ProxyAddr    string `json:"proxy_addr"`
	ControlAddr  string `json:"control_addr"`
	ControlToken string `json:"control_token"`
	// ControlSocket is used instead of ControlAddr where there is one (Linux).
	ControlSocket string `json:"control_socket,omitempty"`
}

func runInfoPath(dir string) string { return filepath.Join(dir, "run.json") }

// WriteRunInfo records the running process. The token is written through a
// temporary file that already has the protected data-folder ACL (never a
// readable file, even briefly).
func WriteRunInfo(dir string, ri RunInfo) error {
	b, _ := json.Marshal(ri)
	return writeDataFileAtomic(runInfoPath(dir), b, 0o600)
}

// ReadRunInfo returns the recorded running process, if any.
func ReadRunInfo(dir string) (RunInfo, bool) {
	b, err := os.ReadFile(runInfoPath(dir))
	if err != nil {
		return RunInfo{}, false
	}
	var ri RunInfo
	if json.Unmarshal(b, &ri) != nil || ri.ControlAddr == "" || ri.ControlToken == "" {
		return RunInfo{}, false
	}
	return ri, true
}

// RemoveRunInfo deletes run.json.
func RemoveRunInfo(dir string) { _ = os.Remove(runInfoPath(dir)) }

// RandomToken returns a 256-bit hex token.
func RandomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("1key: system random source failed")
	}
	return hex.EncodeToString(b)
}
