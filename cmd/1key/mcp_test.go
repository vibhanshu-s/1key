package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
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

// An agent learns how to use 1Key from the server itself: which call comes
// first, that the user answers, and how one answer can cover a session.
func TestMCPTellsAgentsHow(t *testing.T) {
	was := desktop
	desktop = true
	defer func() { desktop = was }()
	var out strings.Builder
	in := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}` + "\n" + `{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n"
	if err := serveMCP(context.Background(), strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"never see them", "Call list_accounts first", "Never try to answer that window yourself", "Everything else saved here", "only once for this session", "project_command", "env_key", "Never put a real key in code", "2FA"} {
		if !strings.Contains(strings.ReplaceAll(out.String(), `\"`, `"`), w) {
			t.Errorf("agents are not told %q", w)
		}
	}
	for _, tool := range mcpTools {
		req := tool["inputSchema"].(schema)["required"].([]string)
		if n := tool["name"]; n != "list_accounts" && n != "page" && !slices.Contains(req, "reason") {
			t.Errorf("%s can ask the user without a reason", n)
		}
	}
	// No tool can be used without the user, and none returns a secret: a new
	// tool must be added to docs/GOALS.md and here on purpose.
	if len(mcpTools) != 5 {
		t.Errorf("%d tools", len(mcpTools))
	}
}

// project_command and `1key exec` must find the same file, or the user would be
// asked twice.
func TestFindProgram(t *testing.T) {
	dir := t.TempDir()
	name := "tool"
	if runtime.GOOS == "windows" {
		name = "tool.exe"
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o700); err != nil {
		t.Fatal(err)
	}
	here := "." + string(filepath.Separator) + name
	if p, err := findProgram(dir, here); err != nil || p != filepath.Join(dir, name) {
		t.Errorf("%s: %s %v", here, p, err)
	}
	if p, err := findProgram(t.TempDir(), here); err == nil {
		t.Errorf("found in another folder: %s", p)
	}
	if _, err := findProgram(dir, name); err == nil {
		t.Error("a file in the folder counts only when it is written with .\\")
	}
	if p, err := findProgram(dir, "go"); err != nil || !filepath.IsAbs(p) {
		t.Errorf("go: %s %v", p, err)
	}
}
