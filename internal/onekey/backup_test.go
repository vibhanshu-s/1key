package onekey

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"1api.local/core/internal/audit"
	"1api.local/core/internal/canary"
	"1api.local/core/internal/keyprovider"
)

const nextPass = "violet tractor lemon seven"

// savedSecret reads what is stored for name, the way a forwarded call does.
func savedSecret(t *testing.T, s *Service, name string) string {
	t.Helper()
	ctx := context.Background()
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, use, err := s.openKey(ctx, s.ukd, name, map[string]any{}, func() bool { return true })
	if err != nil {
		t.Fatalf("%s cannot be used: %v", name, err)
	}
	var got string
	if err := use.Use(func(b []byte) error { got = string(b); return nil }); err != nil {
		t.Fatal(err)
	}
	return got
}

func addTestKey(t *testing.T, s *Service, name string) string {
	t.Helper()
	k := string(fakeKey(canary.NewRegistered(name)))
	if _, err := s.AddKey(context.Background(), AddKeyRequest{Name: name, Provider: "openai", Secret: []byte(k)}); err != nil {
		t.Fatal(err)
	}
	return k
}

func nothing(io.Reader) error { return nil }

func empty(t *testing.T, dir string) {
	t.Helper()
	if e, err := os.ReadDir(dir); err == nil && len(e) > 0 {
		t.Fatalf("left behind: %v", e)
	}
}

func TestBackupAndRestore(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestService(t)
	secret := addTestKey(t, s, "shop")
	if _, err := s.AddLogin(ctx, "forum", "https://forum.example.com/login", LoginInput{Username: "someone@example.com", Password: "a-forum-password"}); err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(t.TempDir(), "My Backups")
	if _, _, err := s.Backup(ctx, folder, []byte("not the passphrase")); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	empty(t, folder)
	a, logOK, err := s.Backup(ctx, folder, []byte(testPass))
	if err != nil || !logOK {
		t.Fatal(logOK, err)
	}
	b, _, err := s.Backup(ctx, folder, []byte(testPass))
	if err != nil || a == b {
		t.Fatalf("second backup replaced the first: %v", err)
	}
	data, _ := os.ReadFile(a)
	if left, _ := filepath.Glob(filepath.Join(s.dir, "*trial*")); len(left) > 0 || savedSecret(t, s, "shop") != secret {
		t.Errorf("trying the backup out left something: %v", left)
	}
	for _, w := range []string{secret, "shop", "forum", "someone", "SQLite"} {
		if bytes.Contains(data, []byte(w)) {
			t.Errorf("the file shows %q", w)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(s.dir, "*backup*")); len(left) > 0 {
		t.Errorf("temporary copy left: %v", left)
	}
	addTestKey(t, s, "later")

	dir := filepath.Join(t.TempDir(), "new")
	for name, c := range map[string]struct {
		data []byte
		pass string
		want error
	}{
		"wrong passphrase": {data, "not the passphrase", ErrBackupLocked},
		"no passphrase":    {data, "", ErrBackupLocked},
		"changed":          {append(bytes.Clone(data[:len(data)-1]), data[len(data)-1]^1), testPass, ErrBackupLocked},
		"cut short":        {data[:len(data)/2], testPass, ErrBackupLocked},
		"empty":            {nil, testPass, ErrNotBackup},
		"some other file":  {[]byte("%PDF-1.7\nhello"), testPass, ErrNotBackup},
		"weaker settings":  {bytes.Replace(data, []byte(`"m":65536`), []byte(`"m":8`), 1), testPass, ErrNotBackup},
		"costlier":         {bytes.Replace(data, []byte(`"t":3`), []byte(`"t":4`), 1), testPass, ErrNotBackup},
	} {
		if _, err := Restore(ctx, dir, c.data, []byte(c.pass), Options{}); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
		empty(t, dir)
	}
	// A file that opens but holds rubbish.
	bad, _ := keyprovider.SealWithPassphrase([]byte(testPass), backupFormat, []byte("rubbish"))
	if _, err := Restore(ctx, dir, bad, []byte(testPass), Options{}); !errors.Is(err, ErrBackupInvalid) {
		t.Errorf("rubbish: %v", err)
	}
	empty(t, dir)

	r, err := Restore(ctx, dir, data, []byte(testPass), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if r.LogAltered() {
		t.Error("says the log was altered")
	}
	if got := savedSecret(t, r, "shop"); got != secret {
		t.Error("the restored key is different")
	}
	if got := savedSecret(t, r, "forum"); !strings.Contains(got, "a-forum-password") {
		t.Error("the restored login is different")
	}
	ks, _ := r.ListKeys(ctx)
	if len(ks) != 2 {
		t.Errorf("restored %d items", len(ks))
	}
	if _, err := Restore(ctx, dir, data, []byte(testPass), Options{}); !errors.Is(err, ErrAlreadyInitialized) {
		t.Errorf("restored over existing data: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = Open(ctx, dir, Options{}) // as at the next start
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err := r.Unlock(ctx, []byte(testPass)); err != nil {
		t.Fatal(err)
	}
	if _, err := r.VerifyAudit(ctx); err != nil {
		t.Error(err)
	}
}

func TestChangePassphrase(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestService(t)
	secret := addTestKey(t, s, "shop")
	for _, c := range []struct {
		old, next string
		want      error
	}{{"not the passphrase", nextPass, ErrWrongPassphrase}, {testPass, "short", ErrWeakPassphrase}, {testPass, testPass, ErrSamePass}} {
		if err := s.ChangePassphrase(ctx, []byte(c.old), []byte(c.next)); !errors.Is(err, c.want) {
			t.Fatalf("got %v, want %v", err, c.want)
		}
		if err := s.VerifyPassphrase(ctx, []byte(testPass)); err != nil || s.Locked() {
			t.Fatal("a refused change did something")
		}
	}
	if err := s.ChangePassphrase(ctx, []byte(testPass), []byte(nextPass)); err != nil {
		t.Fatal(err)
	}
	if savedSecret(t, s, "shop") != secret {
		t.Fatal("key lost")
	}
	s.Lock()
	if err := s.Unlock(ctx, []byte(testPass)); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("old passphrase: %v", err)
	}
	if err := s.Unlock(ctx, []byte(nextPass)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyAudit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(s.dir, passChangeFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the change file was left behind")
	}
}

// 1Key (or the computer) can stop at any moment of a change. Exactly one of
// the two passphrases must always open everything.
func TestChangePassphraseSurvivesCrash(t *testing.T) {
	ctx := context.Background()
	reopen := func(s *Service, works, fails string) {
		t.Helper()
		dir := s.dir
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		n, err := Open(ctx, dir, Options{})
		if err != nil {
			t.Fatal(err)
		}
		defer n.Close()
		if err := n.Unlock(ctx, []byte(fails)); !errors.Is(err, ErrWrongPassphrase) {
			t.Fatalf("%q: %v", fails, err)
		}
		if err := n.Unlock(ctx, []byte(works)); err != nil {
			t.Fatalf("%q: %v", works, err)
		}
		savedSecret(t, n, "shop")
		if _, err := n.VerifyAudit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	for step, crash := range map[string]func(dir string, c passChange){
		"decided, nothing replaced": func(string, passChange) {},
		"first item replaced": func(dir string, c passChange) {
			_ = os.WriteFile(filepath.Join(dir, "keys", kekItemFile), c.KEK, 0o600)
		},
		"second item replaced": func(dir string, c passChange) {
			_ = os.WriteFile(filepath.Join(dir, "keys", rootItemFile), c.Root, 0o600)
		},
	} {
		t.Run(step, func(t *testing.T) {
			s, _ := newTestService(t)
			addTestKey(t, s, "shop")
			if err := s.preparePassphrase(ctx, 1, []byte(testPass), []byte(nextPass)); err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(filepath.Join(s.dir, passChangeFile))
			var c passChange
			if err != nil || json.Unmarshal(b, &c) != nil {
				t.Fatal(err)
			}
			crash(s.dir, c)
			reopen(s, nextPass, testPass)
		})
	}
	t.Run("before the decision", func(t *testing.T) {
		s, _ := newTestService(t)
		addTestKey(t, s, "shop")
		_ = os.WriteFile(filepath.Join(s.dir, ".1key-123.tmp"), []byte(`{"kek":"`), 0o600) // half-written
		reopen(s, testPass, nextPass)
	})
}

func TestRewrapChecksOldPassphrase(t *testing.T) {
	s, _ := newTestService(t)
	p, err := audit.NewPassphraseRootProvider(s.dir, []byte("not the passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.RewrapRootItem(context.Background(), []byte(nextPass)); err == nil {
		t.Fatal("rewrapped without the old passphrase")
	}
}

func TestLocksWhenIdle(t *testing.T) {
	ctx := context.Background()
	s, c := newTestService(t)
	limit := 15 * time.Minute
	lockedAfter := func(d time.Duration) bool { c.t = c.t.Add(d); return s.LockIfIdle(ctx, limit) }
	if lockedAfter(14 * time.Minute) {
		t.Fatal("too early")
	}
	s.Touch()
	if lockedAfter(14 * time.Minute) {
		t.Fatal("use did not count")
	}
	end := s.idle.begin()
	if lockedAfter(time.Hour) {
		t.Fatal("cut off a call under way")
	}
	end()
	end() // counted once
	if s.idle.busy.Load() != 0 || lockedAfter(14*time.Minute) {
		t.Fatal("the time starts when the call ends")
	}
	if s.LockIfIdle(ctx, 0) {
		t.Fatal("locked although turned off")
	}
	c.t = c.t.Add(-24 * time.Hour) // the clock is corrected
	if lockedAfter(0) || lockedAfter(14*time.Minute) {
		t.Fatal("a clock change locked it")
	}
	if !lockedAfter(2*time.Minute) || !s.Locked() {
		t.Fatal("did not lock")
	}
	if lockedAfter(time.Hour) {
		t.Fatal("locked twice")
	}
}

func TestBackupAndPassphraseAPI(t *testing.T) {
	s, _ := agentStack(t)
	folder := t.TempDir()
	shown := ""
	s.ctl.SetApp(AppOptions{BackupDir: func() (string, error) { return folder, nil }, ShowBackups: func(d string) error { shown = d; return nil }})
	p := openPage(t, s, nil)
	pass := func(v string) map[string]string { return map[string]string{"passphrase": v} }
	change := map[string]string{"old": testPass, "new": nextPass}
	for path, in := range map[string]any{"backup": pass(testPass), "passphrase": change, "settings": map[string]int{"lock_minutes": 5}, "backup/show": nil} {
		if c := p.do("POST", path, in, nil); c != 401 {
			t.Errorf("%s before the passphrase: %d", path, c)
		}
		// A program that knows the control token gets nowhere either.
		if c := cliPost(t, s, path, in); c < 400 {
			t.Errorf("%s with the control token: %d", path, c)
		}
	}
	empty(t, folder)
	if c := p.open(testPass); c != 200 {
		t.Fatal(c)
	}
	if c := p.do("POST", "restore", map[string]any{"data": []byte("x"), "passphrase": testPass}, nil); c != 400 {
		t.Errorf("restore over existing data: %d", c)
	}
	// An open page alone is not enough: other programs can click buttons.
	if c := p.do("POST", "backup", pass(""), nil); c != 401 {
		t.Errorf("no passphrase: %d", c)
	}
	s.ctl.passBlocked = time.Time{}
	var out struct{ File string }
	if c := p.do("POST", "backup", pass(testPass), &out); c != 200 || filepath.Dir(out.File) != folder {
		t.Fatalf("backup: %d %v", c, out)
	}
	if c := p.do("POST", "backup/show", nil, nil); c != 200 || shown != folder {
		t.Errorf("show: %d %q", c, shown)
	}
	var cfg struct {
		LockMinutes int       `json:"lock_minutes"`
		LastBackup  time.Time `json:"last_backup"`
	}
	for in, want := range map[int]int{5: 200, 0: 200, -1: 200, -2: 400, 1441: 400} {
		if c := p.do("POST", "settings", map[string]int{"lock_minutes": in}, nil); c != want {
			t.Errorf("lock after %d: %d", in, c)
		}
		if p.do("GET", "settings", nil, &cfg); want == 200 && cfg.LockMinutes != in {
			t.Errorf("lock after %d reads back as %d", in, cfg.LockMinutes)
		}
	}
	if time.Since(cfg.LastBackup).Abs() > time.Hour {
		t.Errorf("last backup %v", cfg.LastBackup)
	}
	// Doing something in the window counts as use; the page's own refresh not.
	for in, want := range map[string]bool{"settings": true, "state": false} {
		s.svc.idle.last.Store(1)
		if in == "state" {
			p.do("GET", in, nil, nil)
		} else {
			p.do("POST", in, map[string]int{"lock_minutes": 5}, nil)
		}
		if got := s.svc.idle.last.Load() > 1; got != want {
			t.Errorf("%s counts as use: %v", in, got)
		}
	}
	q := openPage(t, s, nil)
	q.open(testPass)
	if c := p.do("POST", "passphrase", change, nil); c != 200 {
		t.Fatal(c)
	}
	var st pageState
	if p.do("GET", "state", nil, &st); !st.Open {
		t.Error("the page that changed it was closed")
	}
	st = pageState{}
	if q.do("GET", "state", nil, &st); st.Open {
		t.Error("another page stayed open")
	}
}

func FuzzOpenBackup(f *testing.F) {
	good, _ := keyprovider.SealWithPassphrase([]byte(testPass), backupFormat, []byte("x"))
	f.Add(good)
	f.Add([]byte("{}\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if bytes.Equal(data, good) {
			return
		}
		if _, err := unpackBackup(data, []byte("wrong"), nothing); err == nil {
			t.Fatal("opened")
		}
	})
}

func cliPost(t *testing.T, s *stack, path string, in any) int {
	t.Helper()
	b, _ := json.Marshal(in)
	req, _ := http.NewRequest("POST", s.ctlSrv.URL+"/api/"+path, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+s.ctlTok)
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	return r.StatusCode
}
