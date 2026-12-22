package main

import (
	"bufio"
	"context"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

// Review B11: Ctrl+C (context cancel) at a hidden prompt returns promptly
// even while stdin is blocked. This checks the restore path runs (call
// order); the real terminal echo restore needs a TTY and is verified by hand.
func TestReadSecretReturnsOnCancel(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	oldIn, oldCtx := stdin, runCtx
	defer func() { stdin, runCtx = oldIn, oldCtx }()
	stdin = bufio.NewReader(pr)
	restored := make(chan struct{})
	oldEcho := echoOff
	defer func() { echoOff = oldEcho }()
	echoOff = func(f *os.File, fn func() error) error {
		err := fn()
		close(restored) // the real withEchoOff restores the terminal here
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	runCtx = ctx
	done := make(chan error, 1)
	go func() { _, err := readSecret(""); done <- err }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "nothing was changed") {
			t.Fatalf("cancelled prompt error = %v, want a clear cancelled message", err)
		}
		select {
		case <-restored:
		default:
			t.Fatal("terminal echo restore path did not run after cancel")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("prompt did not return after cancel")
	}
}
