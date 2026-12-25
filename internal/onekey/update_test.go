package onekey

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"1api.local/core/internal/mockupstream"
)

// signUpdate does what website/build.mjs does.
func signUpdate(k ed25519.PrivateKey, u any) []byte {
	b, _ := json.Marshal(u)
	out, _ := json.Marshal(signedUpdate{b, ed25519.Sign(k, append([]byte(updateLabel), b...))})
	return out
}

func describe(version string, program []byte) Update {
	sum := sha256.Sum256(program)
	return Update{Version: version, File: "1key-v" + version + "-windows-amd64.exe", Size: int64(len(program)), SHA256: hex.EncodeToString(sum[:]), Notes: []string{"Better"}}
}

func TestNewerVersion(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"0.1.6", "0.1.5", true}, {"0.1.10", "0.1.9", true}, {"0.2.0", "0.1.9", true}, {"1.0.0", "0.9.9", true}, {"0.1.5", "0.1.5", false}, {"0.1.4", "0.1.5", false},
		{"0.0.9", "0.1.0", false}, {"", "0.1.5", false}, {"0.1.6-x", "0.1.5", false}, {"0.1.06", "0.1.5", false}, {"9", "0.1.5", false}, {"0.1.6\n", "0.1.5", false}, {"999999.0.0", "0.1.5", false}} {
		if NewerVersion(c.a, c.b) != c.want {
			t.Errorf("%q later than %q: want %v", c.a, c.b, c.want)
		}
	}
	if !versionRE.MatchString(Version) {
		t.Errorf("this version can never be updated: %q", Version)
	}
}

func TestUpdateNeedsTheMakersSignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	key, good := hex.EncodeToString(pub), describe("9.0.0", []byte("x"))
	if u, err := readUpdate(signUpdate(priv, good), key); err != nil || u.Version != "9.0.0" {
		t.Fatal(u, err)
	}
	with := func(f func(*Update)) []byte { u := good; f(&u); return signUpdate(priv, u) }
	plain, _ := json.Marshal(good)
	unlabelled, _ := json.Marshal(signedUpdate{plain, ed25519.Sign(priv, plain)})
	var changed signedUpdate
	_ = json.Unmarshal(signUpdate(priv, good), &changed)
	changed.Update = bytes.Replace(changed.Update, []byte("9.0.0"), []byte("9.0.1"), 1)
	altered, _ := json.Marshal(changed)
	for name, b := range map[string][]byte{
		"another key": signUpdate(other, good), "not signed": plain, "changed afterwards": altered, "a signature for something else": unlabelled, "empty": nil, "no JSON": []byte("<html>"),
		"another file": with(func(u *Update) { u.File = "../1key.exe" }), "no version": with(func(u *Update) { u.Version = "new" }),
		"too large": with(func(u *Update) { u.Size = maxUpdate + 1 }), "no size": with(func(u *Update) { u.Size = 0 }), "no checksum": with(func(u *Update) { u.SHA256 = "" }),
	} {
		if _, err := readUpdate(b, key); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, k := range []string{"", "00", strings.Repeat("0", 63)} {
		if _, err := readUpdate(signUpdate(priv, good), k); err == nil {
			t.Errorf("accepted with the key %q", k)
		}
	}
	if NewUpdater(t.TempDir(), "1key"+exeEnding, "", nil) != nil {
		t.Error("updates without a key")
	}
	if UpdateKey != "" {
		if b, err := hex.DecodeString(UpdateKey); err != nil || len(b) != ed25519.PublicKeySize {
			t.Error("UpdateKey is not a key")
		}
	}
}

func runPlain(ctx context.Context, exe string, args ...string) error {
	return exec.CommandContext(ctx, exe, args...).Run()
}

// fakeProgram says it is 1Key of the given version.
func fakeProgram(t *testing.T, version string) []byte {
	t.Helper()
	d := t.TempDir()
	src, exe := filepath.Join(d, "main.go"), filepath.Join(d, "x.exe")
	if err := os.WriteFile(src, []byte("package main\nimport \"os\"\nfunc main() { if len(os.Args) != 3 || os.Args[1] != \"version\" || os.Args[2] != \""+version+"\" { os.Exit(1) } }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("go", "build", "-o", exe, src).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestUpdateInstall(t *testing.T) {
	if runtime.GOOS != "windows" || runtime.GOARCH != "amd64" {
		t.Skip("updates are for Windows")
	}
	up, err := mockupstream.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	pub, priv, _ := ed25519.GenerateKey(nil)
	dir := filepath.Join(t.TempDir(), "Programs", "1Key")
	p := NewUpdater(dir, "1key"+exeEnding, hex.EncodeToString(pub), runPlain)
	p.Roots, p.Dial = up.Pool, func(a string) string { s, _ := up.DialOverride(a); return s }
	old := filepath.Join(t.TempDir(), "old.exe")
	_ = os.WriteFile(old, []byte("old"), 0o600)
	kept, err := KeepCopy(dir, old)
	if err != nil {
		t.Fatal(err)
	}
	ctx, exe := context.Background(), fakeProgram(t, "9.0.0")
	good := describe("9.0.0", exe)
	offer := func(u Update, body []byte) {
		up.Serve("/downloads/"+updateFile, signUpdate(priv, u))
		up.Serve("/downloads/"+u.File, body)
	}
	install := func() string {
		t.Helper()
		done := make(chan string, 1)
		if err := p.Install(ctx, func(to string, _ Update) { done <- to }); err != nil {
			t.Fatal(err)
		}
		return <-done
	}

	if _, err := p.Check(ctx); err == nil || p.State() != nil {
		t.Fatal("found something that is not there")
	}
	offer(describe(Version, exe), exe)
	if u, err := p.Check(ctx); err != nil || u != nil {
		t.Fatalf("offers the same version: %v %v", u, err)
	}
	if p.Install(ctx, nil) != errUpdateNone {
		t.Fatal("installs without having found anything")
	}
	seen := up.Last()
	if seen.Host != UpdateHost || seen.Query != "" || seen.Body != "" || seen.Header.Get("User-Agent") != "1Key" || len(seen.Header) != 2 { // and Connection: close
		t.Errorf("more is sent than needed: %+v", seen)
	}

	// None of these may take the place of the program that works.
	swapped := bytes.Clone(exe)
	swapped[len(swapped)-1] ^= 1
	liar := describe("9.0.0", exe)
	liar.Version, liar.File = "9.0.1", "1key-v9.0.1-windows-amd64.exe"
	for name, c := range map[string]struct {
		u    Update
		body []byte
	}{"another program": {good, swapped}, "longer": {good, append(bytes.Clone(exe), 0)}, "cut off": {good, exe[:len(exe)-1]}, "nothing": {good, nil},
		"not a program": {describe("9.0.0", []byte("text")), []byte("text")}, "says another version": {liar, exe}} {
		offer(c.u, c.body)
		if u, err := p.Check(ctx); err != nil || u == nil {
			t.Fatal(name, err)
		}
		if to := install(); to != "" {
			t.Errorf("%s: installed", name)
		}
		if s := p.State(); s == nil || s.Busy || s.Failed == "" {
			t.Errorf("%s: the user is not told: %+v", name, s)
		}
		if b, _ := os.ReadFile(kept); string(b) != "old" {
			t.Fatalf("%s: the old program is gone", name)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*")); len(left) != 1 {
		t.Errorf("left behind: %v", left)
	}

	// What was found is no longer there, but something newer is.
	offer(describe("8.0.0", exe), nil)
	if u, err := p.Check(ctx); err != nil || u == nil || u.Notes[0] != "Better" {
		t.Fatal(u, err)
	}
	offer(good, exe)
	if _, ok := NewerCopy(dir, p.Key); ok {
		t.Error("the old copy counts as newer")
	}
	if to := install(); to != kept {
		t.Fatalf("installed at %q: %+v", to, p.State())
	}
	if b, _ := os.ReadFile(kept); !bytes.Equal(b, exe) {
		t.Fatal("another file was installed")
	}
	// An old download opens the newer copy, as long as nobody changed that.
	if to, ok := NewerCopy(dir, p.Key); !ok || to != kept {
		t.Error("the new copy is not found")
	}
	if _, ok := NewerCopy(dir, strings.Repeat("ab", 32)); ok {
		t.Error("anyone can sign the copy")
	}
	_ = os.WriteFile(kept, swapped, 0o700)
	if _, ok := NewerCopy(dir, p.Key); ok {
		t.Error("a changed copy would be started")
	}
}

func TestUpdatesAPI(t *testing.T) {
	if runtime.GOOS != "windows" || runtime.GOARCH != "amd64" {
		t.Skip("updates are for Windows")
	}
	s, _ := agentStack(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	u := NewUpdater(filepath.Join(t.TempDir(), "p"), "1key"+exeEnding, hex.EncodeToString(pub), runPlain)
	u.Roots, u.Dial = s.up.Pool, func(a string) string { d, _ := s.up.DialOverride(a); return d }
	restart := make(chan string, 1)
	s.ctl.SetApp(AppOptions{Updates: u, Restart: func(exe string) { restart <- exe }})
	exe := fakeProgram(t, "9.0.0")
	s.up.Serve("/downloads/"+updateFile, signUpdate(priv, describe("9.0.0", exe)))
	s.up.Serve("/downloads/1key-v9.0.0-windows-amd64.exe", exe)
	asked := func() (n int) {
		for _, r := range s.up.Requests() {
			if r.Host == UpdateHost {
				n++
			}
		}
		return n
	}
	p := openPage(t, s, nil)
	for _, do := range []string{"on", "off", "check", "install"} {
		if c := p.do("POST", "updates/"+do, map[string]string{}, nil); c != 401 {
			t.Errorf("%s before the passphrase: %d", do, c)
		}
		if c := cliPost(t, s, "updates/"+do, map[string]string{}); c < 400 {
			t.Errorf("%s with the control token: %d", do, c)
		}
	}
	if c := p.open(testPass); c != 200 {
		t.Fatal(c)
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go s.ctl.WatchUpdates(ctx, 5*time.Millisecond)
	time.Sleep(200 * time.Millisecond)
	if asked() != 0 {
		t.Fatal("looked for updates without being asked to")
	}
	if c := p.do("POST", "updates/off", map[string]string{}, nil); c != 200 {
		t.Fatal(c)
	}
	time.Sleep(200 * time.Millisecond)
	if asked() != 0 {
		t.Fatal("looked for updates although that is off")
	}
	var set struct {
		Can     bool   `json:"can_update"`
		Updates string `json:"updates"`
	}
	if p.do("GET", "settings", nil, &set); !set.Can || set.Updates != "off" {
		t.Errorf("%+v", set)
	}
	var out struct{ Update *Update }
	if c := p.do("POST", "updates/on", map[string]string{}, &out); c != 200 || out.Update == nil || out.Update.Version != "9.0.0" {
		t.Fatal(c, out)
	}
	time.Sleep(200 * time.Millisecond)
	if n := asked(); n != 1 {
		t.Errorf("asked %d times at once", n)
	}
	u.mu.Lock()
	u.next = time.Time{} // a day later
	u.mu.Unlock()
	for dl := time.Now().Add(10 * time.Second); asked() < 2; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(dl) {
			t.Fatal("does not look by itself")
		}
	}
	time.Sleep(200 * time.Millisecond)
	if n := asked(); n != 2 {
		t.Errorf("looked %d times on one day", n)
	}
	if c := p.do("POST", "updates/other", map[string]string{}, nil); c < 400 {
		t.Error(c)
	}
	if c := p.do("POST", "updates/install", map[string]string{}, nil); c != 200 {
		t.Fatal(c)
	}
	select {
	case to := <-restart:
		if b, _ := os.ReadFile(to); !bytes.Equal(b, exe) {
			t.Errorf("starts another program: %s", to)
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("not installed: %+v", u.State())
	}
	if c := p.do("POST", "updates/install", map[string]string{}, nil); c < 400 {
		t.Error("installs twice at once")
	}
	var log []struct{ Event string }
	p.do("GET", "audit?limit=50", nil, &log)
	all := ""
	for _, e := range log {
		all += e.Event + " "
	}
	for _, want := range []string{"onekey.update_checked", "onekey.update_fetched", "onekey.update_installed"} {
		if !strings.Contains(all, want) {
			t.Errorf("not in the activity: %s (%s)", want, all)
		}
	}
}
