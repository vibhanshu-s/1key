package onekey

import (
	"context"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const recoveredPass = "purple anchor biscuit nine"

func TestBackupCodes(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestService(t)
	secret := addTestKey(t, s, "openai")
	if _, err := s.NewCodes(ctx, []byte("not the passphrase")); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("codes without the passphrase: %v", err)
	}
	if !s.CodesMade().IsZero() {
		t.Fatal("codes exist although none were made")
	}
	first, err := s.NewCodes(ctx, []byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	codes, err := s.NewCodes(ctx, []byte(testPass))
	if err != nil || len(codes) != codeCount || s.CodesMade().IsZero() {
		t.Fatal(codes, err)
	}
	file := filepath.Join(s.dir, recoveryFile)
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, c := range codes {
		if !regexp.MustCompile(`^([0-9A-HJKMNP-TV-Z]{5}-){4}[0-9A-HJKMNP-TV-Z]{5}$`).MatchString(c) || seen[c] {
			t.Errorf("code %q", c)
		}
		seen[c] = true
		if strings.Contains(string(b), c) || strings.Contains(string(b), plainCode(c)) {
			t.Error("a code is stored")
		}
	}
	if strings.Contains(string(b), testPass) {
		t.Fatal("the passphrase is stored")
	}
	// Every code opens the sealed copy, however it is typed; nothing else does.
	r, ok := readCodes(s.dir)
	if !ok {
		t.Fatal("unreadable")
	}
	for i, c := range codes {
		typed := strings.NewReplacer("0", "o", "1", "l", "-", " ").Replace(strings.ToLower(c))
		if p, ok := r.Codes[i].open(typed); !ok || string(p) != testPass {
			t.Errorf("code %d typed as %q does not open", i, typed)
		}
		if _, ok := r.Codes[(i+1)%codeCount].open(c); ok {
			t.Error("a code opens the copy of another")
		}
	}

	s.Lock()
	if _, err := s.NewCodes(ctx, []byte(testPass)); !errors.Is(err, ErrLocked) {
		t.Fatalf("codes from a locked 1Key: %v", err)
	}
	for name, c := range map[string]string{"empty": "", "short": codes[0][:20], "from an earlier set": first[0], "one character off": "Z" + codes[0][1:] + "Z"} {
		if err := s.OpenWithCode(ctx, c, []byte(recoveredPass)); !errors.Is(err, ErrWrongPassphrase) || !s.Locked() {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := s.OpenWithCode(ctx, codes[0], []byte("short")); !errors.Is(err, ErrWeakPassphrase) || !s.Locked() {
		t.Fatalf("weak passphrase: %v", err)
	}
	if err := s.OpenWithCode(ctx, codes[3], []byte(recoveredPass)); err != nil || s.Locked() {
		t.Fatal(err)
	}
	if got := savedSecret(t, s, "openai"); got != secret {
		t.Fatal("the saved key is not the same any more")
	}
	// One use ends them all, also if an old copy of the file is put back.
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) || !s.CodesMade().IsZero() {
		t.Fatalf("codes are left: %v", err)
	}
	s.Lock()
	if err := s.OpenWithCode(ctx, codes[1], []byte(testPass)); !errors.Is(err, ErrWrongCode) {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.OpenWithCode(ctx, codes[1], []byte("another long passphrase")); !errors.Is(err, ErrOldCode) || !s.Locked() {
		t.Fatalf("an old code: %v", err)
	}
	if err := s.Unlock(ctx, []byte(testPass)); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("the forgotten passphrase still opens: %v", err)
	}
	if err := s.Unlock(ctx, []byte(recoveredPass)); err != nil {
		t.Fatal(err)
	}
}

func TestPassphraseChangeEndsCodes(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestService(t)
	codes, err := s.NewCodes(ctx, []byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ChangePassphrase(ctx, []byte(testPass), []byte(nextPass)); err != nil {
		t.Fatal(err)
	}
	if !s.CodesMade().IsZero() {
		t.Fatal("codes are left")
	}
	if err := s.OpenWithCode(ctx, codes[0], []byte(recoveredPass)); !errors.Is(err, ErrWrongCode) {
		t.Fatal(err)
	}
}

// A damaged or planted file is refused, never a crash.
func TestDamagedCodesFile(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestService(t)
	codes, err := s.NewCodes(ctx, []byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	s.Lock()
	for _, in := range []string{"", "{", "null", `{"version":2}`, `{"version":1,"codes":[{}]}`, `{"version":1,"codes":[{"salt":"AA==","box":"AA=="}]}`,
		`{"version":1,"codes":[{"salt":"","box":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}`} {
		if err := os.WriteFile(filepath.Join(s.dir, recoveryFile), []byte(in), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := s.OpenWithCode(ctx, codes[0], []byte(recoveredPass)); !errors.Is(err, ErrWrongCode) || !s.Locked() {
			t.Errorf("%q: %v", in, err)
		}
	}
}

// Codes are for this computer: a backup, which is meant to be stored
// elsewhere, does not hold them.
func TestBackupHasNoCodes(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestService(t)
	if _, err := s.NewCodes(ctx, []byte(testPass)); err != nil {
		t.Fatal(err)
	}
	_, data := madeBackup(t, s)
	dir := t.TempDir()
	n, err := Restore(ctx, dir, data, []byte(testPass), Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if !n.CodesMade().IsZero() {
		t.Fatal("the backup carried the codes")
	}
}

func TestCodesAPI(t *testing.T) {
	s, c := agentStack(t)
	quit := make(chan bool, 1)
	home := t.TempDir()
	s.ctl.SetApp(AppOptions{Exe: "1key.exe", Quit: func() { quit <- true }, Home: func() (string, error) { return home, nil }})
	_ = c
	p := openPage(t, s, nil)
	pass := map[string]string{"passphrase": testPass}
	for _, path := range []string{"codes", "clients/cursor/on", "clients/cursor/off"} {
		if c := p.do("POST", path, pass, nil); c != 401 {
			t.Errorf("%s before the passphrase: %d", path, c)
		}
	}
	for _, path := range []string{"codes", "recover", "quit", "clients/cursor/on"} {
		if c := cliPost(t, s, path, pass); c < 400 {
			t.Errorf("%s with the control token: %d", path, c)
		}
	}
	if kids, _ := os.ReadDir(home); len(kids) > 0 {
		t.Fatal("agent settings written without permission")
	}
	if c := p.open(testPass); c != 200 {
		t.Fatal(c)
	}
	// Other programs can click buttons, so an open window is not enough.
	if c := p.do("POST", "codes", map[string]string{"passphrase": ""}, nil); c != 401 {
		t.Fatalf("codes without the passphrase: %d", c)
	}
	if c := p.do("POST", "codes", pass, nil); c != 429 {
		t.Fatalf("no pause after a wrong passphrase: %d", c)
	}
	s.ctl.passBlocked = time.Time{}
	var out struct{ Codes []string }
	if c := p.do("POST", "codes", pass, &out); c != 200 || len(out.Codes) != codeCount {
		t.Fatal(c, out)
	}
	var cfg struct {
		Made time.Time `json:"codes_made"`
	}
	if p.do("GET", "settings", nil, &cfg); cfg.Made.IsZero() {
		t.Error("settings do not tell there are codes")
	}

	s.svc.Lock()
	q := openPage(t, s, nil)
	use := map[string]string{"code": strings.Repeat("A", 25), "new": recoveredPass}
	if c := q.do("POST", "recover", use, nil); c != 401 {
		t.Fatalf("wrong code: %d", c)
	}
	use["code"] = out.Codes[5]
	if c := q.do("POST", "recover", use, nil); c != 429 {
		t.Fatalf("codes can be tried without a pause: %d", c)
	}
	s.ctl.passBlocked = time.Time{}
	if c := q.do("POST", "recover", use, nil); c != 200 {
		t.Fatalf("a good code: %d", c)
	}
	var st pageState
	if q.do("GET", "state", nil, &st); !st.Open {
		t.Error("not open after a backup code")
	}
	if p.do("GET", "state", nil, &st); st.Open {
		t.Error("another page opened with it")
	}

	var agents []CodingAgent
	if c := q.do("POST", "clients/cursor/on", nil, &agents); c != 200 || len(agents) == 0 {
		t.Fatal(c)
	}
	if b, err := os.ReadFile(filepath.Join(home, ".cursor", "mcp.json")); err != nil || !strings.Contains(string(b), `"1key.exe"`) {
		t.Fatalf("%s %v", b, err)
	}
	if c := q.do("POST", "clients/nothing/on", nil, nil); c != 400 {
		t.Errorf("unknown agent: %d", c)
	}
	if c := q.do("POST", "quit", nil, nil); c != 200 {
		t.Fatal(c)
	}
	select {
	case <-quit:
	case <-time.After(5 * time.Second):
		t.Fatal("did not quit")
	}
}

// The passphrase is asked once: 1Key's own window, opened again, is open while
// 1Key is. Every other page still has to ask.
func TestWindowOpenedAgain(t *testing.T) {
	s, _ := agentStack(t)
	window := func() (*testPage, http.CookieJar) {
		jar, _ := cookiejar.New(nil)
		r, err := (&http.Client{Jar: jar}).Get(s.ctlSrv.URL + mustURI(t, s.ctl.NewWindowURL()))
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return openPage(t, s, jar), jar
	}
	open := func(p *testPage) bool {
		var st pageState
		if c := p.do("GET", "state", nil, &st); c != 200 {
			t.Fatal(c)
		}
		return st.Open
	}
	w, jar := window()
	if !open(w) || w.do("GET", "keys", nil, nil) != 200 {
		t.Fatal("the window asks again although 1Key is open")
	}
	if open(openPage(t, s, nil)) {
		t.Fatal("a page that is not 1Key's window is open without the passphrase")
	}
	// A new link for someone else does not inherit the window's.
	s.ctl.NewWindowURL()
	if open(openPage(t, s, nil)) {
		t.Fatal("an ordinary link after a window link is open")
	}
	real := s.ctl.now
	s.ctl.now = func() time.Time { return real().Add(30 * 24 * time.Hour) }
	if !open(openPage(t, s, jar)) {
		t.Fatal("the window ended after some weeks")
	}
	s.ctl.now = real

	s.svc.Lock()
	again, _ := window()
	if open(w) || open(openPage(t, s, jar)) || open(again) {
		t.Fatal("open after a lock")
	}
	// Unlocked elsewhere, such as in the terminal: this window was not asked.
	if err := s.svc.Unlock(context.Background(), []byte(testPass)); err != nil {
		t.Fatal(err)
	}
	if open(w) || open(again) || open(openPage(t, s, jar)) {
		t.Fatal("a locked window opened by itself")
	}
	if again.open(testPass) != 200 || !open(again) {
		t.Fatal("does not open")
	}
}
