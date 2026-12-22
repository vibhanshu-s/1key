package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"1api.local/core/internal/logx"
	"1api.local/core/internal/onekey"
)

// Replacing a 1Key inside the running app: never an open one, back to the old
// one if it fails, and with the right settings if it works.
func TestRenew(t *testing.T) {
	ctx := context.Background()
	old, next := []byte("amber canoe whistle forty"), []byte("violet tractor lemon seven")
	dir := t.TempDir()
	if err := onekey.Init(ctx, dir, old); err != nil {
		t.Fatal(err)
	}
	cfg := onekey.Config{ProxyPort: freePort(t), LockMinutes: 7, LastBackup: time.Now().Add(-time.Hour)}
	if err := onekey.SaveConfig(dir, cfg); err != nil {
		t.Fatal(err)
	}
	svc, err := onekey.Open(ctx, dir, onekey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Unlock(ctx, old); err != nil {
		t.Fatal(err)
	}
	path, _, err := svc.Backup(ctx, t.TempDir(), old)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s, err := newServer(dir, cfg, logx.Discard(), svc, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	setup := func(o onekey.Options) (*onekey.Service, error) {
		if err := onekey.Setup(ctx, dir, next, o); err != nil {
			return nil, err
		}
		n, err := onekey.Open(ctx, dir, onekey.Options{})
		if err == nil {
			err = n.Unlock(ctx, next)
		}
		return n, err
	}

	if _, err := s.renew(ctx, true, nil, setup); !errors.Is(err, onekey.ErrAlreadyInitialized) || svc.Locked() {
		t.Fatalf("replaced an open 1Key: %v", err)
	}
	svc.Lock()

	broken := func(o onekey.Options) (*onekey.Service, error) {
		if err := o.Release(); err != nil {
			t.Error(err)
		}
		return nil, errors.New("disk full")
	}
	if _, err := s.renew(ctx, true, nil, broken); err == nil {
		t.Fatal("no error")
	}
	again := s.svc.Load()
	if again == nil || again == svc {
		t.Fatal("the old 1Key was not opened again")
	}
	if err := again.Unlock(ctx, old); err != nil {
		t.Fatal(err)
	}
	again.Lock()

	n, err := s.renew(ctx, true, nil, func(o onekey.Options) (*onekey.Service, error) { return onekey.Restore(ctx, dir, data, old, o) })
	if err != nil {
		t.Fatal(err)
	}
	got, err := onekey.LoadConfig(dir)
	if err != nil || got.ProxyPort != cfg.ProxyPort || got.LockMinutes != 7 || !got.LastBackup.Equal(n.RestoredFrom()) || got.LastBackup.IsZero() {
		t.Errorf("settings after a restore: %+v %v, backup of %v", got, err, n.RestoredFrom())
	}
	// The app's port stays the one in use, whatever the file says by now.
	_ = onekey.SaveConfig(dir, onekey.Config{ProxyPort: 4790})
	n.Lock()
	if _, err := s.renew(ctx, true, nil, setup); err != nil {
		t.Fatal(err)
	}
	if got, _ := onekey.LoadConfig(dir); got.ProxyPort != cfg.ProxyPort || !got.LastBackup.IsZero() {
		t.Errorf("settings after a new start: %+v", got)
	}

	// Neither the new nor the old one opens: nothing closed is kept in use.
	s.svc.Load().Lock()
	ruined := func(o onekey.Options) (*onekey.Service, error) {
		if err := o.Release(); err != nil {
			t.Error(err)
		}
		if err := os.WriteFile(filepath.Join(dir, onekey.DBFileName), []byte("ruined"), 0o600); err != nil {
			t.Error(err)
		}
		return nil, errors.New("disk full")
	}
	if _, err := s.renew(ctx, true, nil, ruined); err == nil || s.svc.Load() != nil {
		t.Errorf("a closed 1Key is still in use (%v)", err)
	}
}
