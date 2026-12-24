package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"1api.local/core/internal/logx"
	"1api.local/core/internal/onekey"
)

// Without internet everything about 1Key itself works; only a request to the
// provider fails, with words that say so.
func TestWithoutInternet(t *testing.T) {
	ctx := context.Background()
	home := filepath.Join(t.TempDir(), "home")
	_ = os.MkdirAll(home, 0o700)
	pass := []byte("amber canoe whistle forty")
	if err := onekey.Setup(ctx, home, pass, onekey.Options{}); err != nil {
		t.Fatal(err)
	}
	lg, _ := logx.New(io.Discard, logx.Options{Level: logx.LevelWarn})
	svc, err := onekey.Open(ctx, home, onekey.Options{Logger: lg})
	if err != nil {
		t.Fatal(err)
	}
	asked := make(chan struct{}, 4)
	s, err := newServer(home, onekey.Config{ProxyPort: freePort(t)}, lg, svc, func() { asked <- struct{}{} }, func() {}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	cl, err := onekey.NewClient(s.ri)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Unlock(ctx, pass); err != nil { // logging in
		t.Fatal(err)
	}
	// .invalid never has an address (RFC 2606): what a computer without internet finds for every name.
	if _, err := svc.AddKey(ctx, onekey.AddKeyRequest{Name: "far", Provider: "custom", Host: "api.offline.invalid", Secret: []byte("sk-offlineofflineoffline0001")}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.AddLogin(ctx, "shop", "https://shop.offline.invalid/login", onekey.LoginInput{Username: "me", Password: "FAKE-password"}); err != nil {
		t.Fatal(err)
	}
	var a struct{ Agent string }
	if err := cl.Do(ctx, "POST", "agent/connect", map[string]string{"name": "test"}, &a); err != nil {
		t.Fatal(err)
	}
	done := make(chan string, 1)
	go func() {
		var r onekey.APIReply
		err := cl.Do(ctx, "POST", "agent/request", map[string]any{"agent": a.Agent, "account": "far", "reason": "Test", "request": map[string]string{"url": "/v1/x"}}, &r)
		if err != nil {
			done <- err.Error()
			return
		}
		done <- r.Body
	}()
	<-asked
	_, asks := svc.Agents(ctx)
	if len(asks) != 1 {
		t.Fatalf("%+v", asks)
	}
	if err := svc.Decide(ctx, asks[0].ID, onekey.Answer{Allow: true}); err != nil {
		t.Fatal(err)
	}
	if got := <-done; !strings.Contains(got, "Check your internet connection") {
		t.Errorf("the agent is told: %s", got)
	}
	svc.Lock()
	if err := svc.Unlock(ctx, pass); err != nil {
		t.Errorf("logging in again: %v", err)
	}
}
