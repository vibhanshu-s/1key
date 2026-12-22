package main

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"

	"1api.local/core/internal/logx"
	"1api.local/core/internal/onekey"
)

// Closing 1Key and starting it again at once: the new one waits until the old
// one has let go of the data.
func TestStartWaitsForTheOldOneToEnd(t *testing.T) {
	ctx, dir := context.Background(), filepath.Join(t.TempDir(), "home")
	t.Setenv("ONEKEY_HOME", dir)
	t.Setenv("LOCALAPPDATA", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	if err := onekey.Setup(ctx, dir, []byte("amber canoe whistle forty"), onekey.Options{}); err != nil {
		t.Fatal(err)
	}
	old, err := onekey.Open(ctx, dir, onekey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := onekey.Open(ctx, dir, onekey.Options{}); !errors.Is(err, onekey.ErrInUse) {
		t.Fatalf("opened twice: %v", err)
	}
	go func() { time.Sleep(600 * time.Millisecond); old.Close() }()
	svc, shown, err := openOrShow(ctx, dir, logx.Discard())
	if err != nil || shown {
		t.Fatal(shown, err)
	}
	defer svc.Close()
	stop, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := openOrShow(stop, dir, logx.Discard()); !errors.Is(err, context.Canceled) {
		t.Errorf("goes on after being told to stop: %v", err)
	}
}

// Another program has the port: 1Key takes the next free one, and leaves the
// one it is set to for the next start.
func TestTakenPortIsNoProblem(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "home")
	t.Setenv("ONEKEY_HOME", dir)
	t.Setenv("LOCALAPPDATA", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	other, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	taken := other.Addr().(*net.TCPAddr).Port
	s, err := newServer(dir, onekey.Config{ProxyPort: taken}, logx.Discard(), nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	host, _, _ := net.SplitHostPort(s.ri.ProxyAddr)
	if s.port == taken || s.port == 0 || host != "127.0.0.1" || s.cfg.ProxyPort != taken {
		t.Errorf("port %d at %s, set to %d", s.port, s.ri.ProxyAddr, s.cfg.ProxyPort)
	}
}
