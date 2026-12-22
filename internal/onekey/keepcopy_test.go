package onekey

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestKeepCopyHelper is the running program in the test below.
func TestKeepCopyHelper(t *testing.T) {
	if os.Getenv("ONEKEY_KEEPCOPY_HELPER") == "" {
		t.Skip("helper")
	}
	_, _ = os.Stdout.WriteString("up\n")
	_, _ = io.Copy(io.Discard, os.Stdin)
}

func TestKeepCopy(t *testing.T) {
	dir, from := filepath.Join(t.TempDir(), "Programs", "1Key"), t.TempDir()
	file := func(name, body string) string {
		p := filepath.Join(from, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	keep := func(self, want string) string {
		t.Helper()
		to, err := KeepCopy(dir, self)
		if err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(to); string(b) != want {
			t.Fatalf("copy holds %.20q, want %q", b, want)
		}
		return to
	}
	one, two, three := file("1", "one"), file("2", "two"), file("3", "three")
	to := keep(one, "one")
	keep(two, "two") // another version
	keep(to, "two")  // the copy itself was started
	if err := os.WriteFile(to, []byte("not 1Key"), 0o600); err != nil {
		t.Fatal(err)
	}
	keep(two, "two") // swapped by another program, or damaged
	if err := os.Remove(to); err != nil {
		t.Fatal(err)
	}
	keep(two, "two") // deleted

	// An agent runs the copy at this moment.
	prog, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := replaceProgram(to, prog); err != nil {
		t.Fatal(err)
	}
	c := exec.Command(to, "-test.run=^TestKeepCopyHelper$")
	c.Env = append(os.Environ(), "ONEKEY_KEEPCOPY_HELPER=1")
	in, _ := c.StdinPipe()
	out, _ := c.StdoutPipe()
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(out, make([]byte, 3)); err != nil {
		t.Fatal(err)
	}
	keep(three, "three")
	_ = in.Close()
	if err := c.Wait(); err != nil {
		t.Errorf("the running one was disturbed: %v", err)
	}
	keep(two, "two")
	if left, _ := filepath.Glob(filepath.Join(dir, "*")); len(left) != 1 {
		t.Errorf("left behind: %v", left)
	}
	if _, err := KeepCopy(dir, filepath.Join(from, "none")); err == nil {
		t.Error("copied a file that is not there")
	}
}
