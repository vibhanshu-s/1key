package main

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"
)

// Ctrl+C or a stop signal ends `1key mcp` although it is waiting for input.
func TestMCPEndsOnSignal(t *testing.T) {
	in, w := io.Pipe()
	defer w.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	var out strings.Builder
	go func() { done <- serveMCP(ctx, in, &out) }()
	if _, err := io.WriteString(w, `{"jsonrpc":"2.0","id":1,"method":"ping"}`+"\n"); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting for input")
	}
}

// The last line counts even without a line end, and the end of input ends it.
func TestMCPAnswersUntilInputEnds(t *testing.T) {
	var out strings.Builder
	if err := serveMCP(context.Background(), strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`+"\n"+`{"jsonrpc":"2.0","id":2,"method":"ping"}`), &out); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(out.String(), `"result":{}`); n != 2 {
		t.Errorf("%d answers: %s", n, out.String())
	}
}
