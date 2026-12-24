package onekey

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"1api.local/core/internal/browser"
	"1api.local/core/internal/keyprovider"
)

// Each test here stands for a way the strict review of 2026-12-22 broke 1Key,
// or broke the code without any test noticing.

func madeBackup(t *testing.T, s *Service) (string, []byte) {
	t.Helper()
	f, _, err := s.Backup(context.Background(), t.TempDir(), []byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	return f, b
}

// A restore or setup that stopped halfway must not block the next one, and
// must not cost the files of an older install either.
func TestRestoreOverRemains(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestService(t)
	secret := addTestKey(t, s, "shop")
	_, data := madeBackup(t, s)
	c, err := unpackBackup(data, []byte(testPass), nothing)
	if err != nil {
		t.Fatal(err)
	}
	for name, files := range map[string]map[string][]byte{
		"stopped after the first key item": {"keys/" + kekItemFile: c.KEK},
		"stopped before the datastore":     {"keys/" + kekItemFile: c.KEK, "keys/" + rootItemFile: c.Root, tempPrefix + "12.tmp": []byte("SQLite")},
		"an old install's files":           {"keys/" + kekItemFile: []byte("old"), DBFileName + "-wal": []byte("old wal"), passChangeFile: []byte("old change")},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			_ = os.Mkdir(filepath.Join(dir, "keys"), 0o700)
			for f, b := range files {
				if err := os.WriteFile(filepath.Join(dir, f), b, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			// A wrong passphrase moves nothing.
			if _, err := Restore(ctx, dir, data, []byte("not the passphrase"), Options{}); !errors.Is(err, ErrBackupLocked) {
				t.Fatal(err)
			}
			for f := range files {
				if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
					t.Fatalf("%s: %v", f, err)
				}
			}
			r, err := Restore(ctx, dir, data, []byte(testPass), Options{})
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			if savedSecret(t, r, "shop") != secret || r.RestoredFrom().IsZero() {
				t.Error("not restored")
			}
			for f, want := range files {
				if strings.HasSuffix(f, ".tmp") {
					continue
				}
				got, _ := filepath.Glob(filepath.Join(dir, asidePrefix+"*", f))
				if len(got) != 1 {
					t.Fatalf("%s was not kept", f)
				}
				if b, _ := os.ReadFile(got[0]); !bytes.Equal(b, want) {
					t.Errorf("%s was changed", f)
				}
			}
		})
	}
	t.Run("a new start", func(t *testing.T) {
		dir := t.TempDir()
		_ = os.Mkdir(filepath.Join(dir, "keys"), 0o700)
		_ = os.WriteFile(filepath.Join(dir, "keys", kekItemFile), c.KEK, 0o600)
		if err := Init(ctx, dir, []byte(testPass)); !errors.Is(err, ErrDamaged) {
			t.Fatalf("the command line must not decide this: %v", err)
		}
		if err := Setup(ctx, dir, []byte(testPass), Options{}); err != nil {
			t.Fatal(err)
		}
		if err := Setup(ctx, dir, []byte(testPass), Options{}); !errors.Is(err, ErrAlreadyInitialized) || !IsInitialized(dir) {
			t.Fatalf("a working 1Key was replaced: %v", err)
		}
	})
}

func alterLog(t *testing.T, s *Service) {
	t.Helper()
	if err := s.st.WriteTx(context.Background(), func(tx *sql.Tx) error {
		var trigger string
		if err := tx.QueryRow(`SELECT sql FROM sqlite_master WHERE name='audit_log_no_update'`).Scan(&trigger); err != nil {
			return err
		}
		for _, q := range []string{`DROP TRIGGER audit_log_no_update`, `UPDATE audit_log SET details = replace(details, 'shop', 'shoq')`, trigger} {
			if _, err := tx.Exec(q); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// Whoever alters the activity log must not take the owner's backups away.
// Both the backup and the restore say so, and the saved items work.
func TestAlteredLogIsReported(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestService(t)
	secret := addTestKey(t, s, "shop")
	alterLog(t, s)
	f, logOK, err := s.Backup(ctx, t.TempDir(), []byte(testPass))
	if err != nil || logOK {
		t.Fatalf("backup: log fine %v, %v", logOK, err)
	}
	data, _ := os.ReadFile(f)
	r, err := Restore(ctx, filepath.Join(t.TempDir(), "new"), data, []byte(testPass), Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if !r.LogAltered() || savedSecret(t, r, "shop") != secret {
		t.Error("not reported, or the key is lost")
	}
}

// The file is read back before 1Key says the backup is made.
func TestBackupIsReadBack(t *testing.T) {
	s, _ := newTestService(t)
	defer func() { readBack = os.ReadFile }()
	readBack = func(p string) ([]byte, error) {
		b, err := os.ReadFile(p)
		b[len(b)-1] ^= 1 // a failing disk
		return b, err
	}
	dir := t.TempDir()
	if _, _, err := s.Backup(context.Background(), dir, []byte(testPass)); !errors.Is(err, ErrBackupWrite) {
		t.Fatalf("a damaged backup counted as made: %v", err)
	}
	empty(t, dir)
}

// A backup made by someone else cannot cost much to open.
func TestHostileBackupIsCheap(t *testing.T) {
	pack := func(meta string, zeros int) []byte {
		var z bytes.Buffer
		w := gzip.NewWriter(&z)
		_, _ = w.Write([]byte(meta))
		block := make([]byte, 1<<20)
		for i := 0; i < zeros; i++ {
			_, _ = w.Write(block)
		}
		_ = w.Close()
		b, err := keyprovider.SealWithPassphrase([]byte(testPass), backupFormat, z.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for name, b := range map[string][]byte{
		"endless line":       pack("", 200),
		"more than it says":  pack(`{"kek":"eA==","root":"eA==","db_size":10}`+"\n", 200),
		"less than it says":  pack(`{"kek":"eA==","root":"eA==","db_size":9999999}`+"\n", 1),
		"larger than allows": pack(`{"kek":"eA==","root":"eA==","db_size":99999999999}`+"\n", 1),
		"no datastore":       pack(`{"kek":"eA==","root":"eA==","db_size":0}`+"\n", 0),
	} {
		if _, err := unpackBackup(b, []byte(testPass), nothing); !errors.Is(err, ErrBackupInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	costly := bytes.Replace(pack("", 0), []byte(`"m":65536`), []byte(`"m":1048576`), 1)
	at := time.Now()
	if _, err := unpackBackup(costly, []byte(testPass), nothing); !errors.Is(err, ErrNotBackup) || time.Since(at) > time.Second {
		t.Errorf("costly settings: %v after %v", err, time.Since(at))
	}
}

// Another program holds a key file open while the passphrase changes.
func TestPassphraseChangeWhileFileIsHeld(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestService(t)
	addTestKey(t, s, "shop")
	keys := filepath.Join(s.dir, "keys")
	free := makeUnwritable(t, keys, filepath.Join(keys, kekItemFile))
	err := s.ChangePassphrase(ctx, []byte(testPass), []byte(nextPass))
	free()
	if !errors.Is(err, ErrPassphraseSet) || !s.Locked() {
		t.Fatalf("must say that the change is made: %v", err)
	}
	if err := s.Unlock(ctx, []byte(testPass)); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("old: %v", err)
	}
	if err := s.Unlock(ctx, []byte(nextPass)); err != nil {
		t.Fatal(err)
	}
	savedSecret(t, s, "shop")
	// Held only for a moment: nobody notices.
	free = makeUnwritable(t, keys, filepath.Join(keys, kekItemFile))
	time.AfterFunc(300*time.Millisecond, free)
	if err := s.ChangePassphrase(ctx, []byte(nextPass), []byte(testPass)); err != nil {
		t.Fatal(err)
	}
}

// Rubbish in the change file replaces nothing.
func TestPlantedPassphraseChange(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestService(t)
	dir, change := s.dir, filepath.Join(s.dir, passChangeFile)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for _, b := range []string{"", "{}", `{"kek":"eA==","root":"eA=="}`, `{"kek":"e30=","root":"e30="}`} {
		_ = os.WriteFile(change, []byte(b), 0o600)
		if n, err := Open(ctx, dir, Options{}); err == nil {
			_ = n.Close()
			t.Errorf("%q was taken", b)
		}
	}
	_ = os.Remove(change)
	n, err := Open(ctx, dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if err := n.Unlock(ctx, []byte(testPass)); err != nil {
		t.Fatal(err)
	}
}

// Guessing through the backup or change form is slowed down like anywhere
// else, and only a first start takes requests as large as a backup.
func TestBackupFormsAreGuarded(t *testing.T) {
	s, _ := agentStack(t)
	folder := t.TempDir()
	s.ctl.SetApp(AppOptions{BackupDir: func() (string, error) { return folder, nil }})
	p := openPage(t, s, nil)
	p.open(testPass)
	for path, wrong := range map[string]map[string]string{"backup": {"passphrase": "wrong wrong wrong"}, "passphrase": {"old": "wrong wrong wrong", "new": nextPass}} {
		s.ctl.passBlocked, s.ctl.passFails = time.Time{}, 0
		if c := p.do("POST", path, wrong, nil); c != 401 || s.ctl.passFails != 1 {
			t.Errorf("%s: %d, %d failures counted", path, c, s.ctl.passFails)
		}
		s.ctl.passBlocked = s.svc.now().Add(time.Hour)
		right := map[string]string{"passphrase": testPass, "old": testPass, "new": nextPass}
		for k := range right {
			if _, ok := wrong[k]; !ok {
				delete(right, k)
			}
		}
		if c := p.do("POST", path, right, nil); c < 400 {
			t.Errorf("%s was not held back: %d", path, c)
		}
	}
	s.ctl.passBlocked = time.Time{}
	var ch struct{ Challenge string }
	_ = json.Unmarshal(p.post("challenge", map[string]string{}), &ch)
	plain, _ := json.Marshal(sealedRequest{Method: "GET", Path: "state", Body: []byte(`"` + strings.Repeat("x", 2*maxAPIBody) + `"`)})
	sealed, _ := seal(p.key, reqSealLabel+ch.Challenge, plain)
	if b := p.post("sealed", sealedEnvelope{Challenge: ch.Challenge, Data: sealed}); !strings.Contains(string(b), "refused") {
		t.Error("a very large request was read although 1Key is set up")
	}
	// The date of a backup cannot be noted: the backup is still made.
	_ = os.WriteFile(filepath.Join(s.svc.dir, "onekey.json"), []byte("{broken"), 0o600)
	var out struct{ File string }
	if c := p.do("POST", "backup", map[string]string{"passphrase": testPass}, &out); c != 200 || out.File == "" {
		t.Errorf("a made backup was reported as failed: %d", c)
	}
}

// Real calls of every kind, and work on a signed-in page, keep 1Key open.
func TestRealUseIsNotCutOff(t *testing.T) {
	ctx := context.Background()
	s, _ := agentStack(t)
	limit := 15 * time.Minute
	var calls atomic.Int32
	doing := ""
	during := func() { // runs while the website or API answers
		calls.Add(1)
		s.svc.idle.last.Store(1)
		if s.svc.LockIfIdle(ctx, limit) {
			t.Error("locked during a call: " + doing)
		}
	}
	addTestKey(t, s.svc, "openai")
	check := func(name string, f func()) {
		t.Helper()
		calls.Store(0)
		doing = name
		// Only now: a browser also asks for things by itself.
		s.up.During.Store(&during)
		f()
		s.up.During.Store(nil)
		if calls.Load() == 0 {
			t.Fatalf("%s: nothing was called", name)
		}
		if s.svc.now().Sub(time.Unix(0, s.svc.idle.last.Load())) > time.Minute {
			t.Errorf("%s did not count as use", name)
		}
	}
	tok, _, err := s.svc.IssuePlaceholder(ctx, "openai", t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	check("virtual key", func() { callProxy(t, s.proxy.URL+"/openai", tok) })
	run, err := s.svc.StartRun(ctx, testPeer, RunRequest{Keys: []string{"openai"}}, s.port)
	if err != nil {
		t.Fatal(err)
	}
	check("started program", func() { callProxy(t, run.Vars["OPENAI_BASE_URL"], run.Vars["OPENAI_API_KEY"]) })
	id, err := s.svc.ConnectAgent(ctx, testPeer, "a")
	if err != nil {
		t.Fatal(err)
	}
	a := s.svc.agents.byID[id]
	a.allowed["openai"], a.allowed["shop"] = true, true
	check("agent", func() {
		cl := controlClient(t, s, "")
		if err := cl.Do(ctx, http.MethodPost, "agent/request", agentCall{Agent: id, Account: "openai", Request: APIRequest{URL: "/v1/models"}}, nil); err != nil {
			t.Error(err)
		}
	})
	// Not a use: asking for something that is not allowed.
	s.svc.idle.last.Store(1)
	if _, err := s.svc.AgentPage(ctx, testPeer, id, "other", PageAction{Do: "read"}); err == nil || s.svc.idle.last.Load() != 1 {
		t.Errorf("a refused request counted as use: %v", err)
	}
	if browser.Find() == "" {
		t.Skip("no Chromium browser installed")
	}
	b, err := browser.Launch(browser.Options{ProfileDir: filepath.Join(t.TempDir(), "p"), Headless: true, ExtraArgs: []string{"--host-resolver-rules=MAP *:443 " + s.up.Addr(), "--ignore-certificate-errors"}})
	if err != nil {
		t.Fatal(err)
	}
	defer closeBrowser(t, b)
	s.svc.SetAgentHooks(nil, b.NewPage)
	if _, err := s.svc.AddLogin(ctx, "shop", "https://api.example.test/login", LoginInput{Username: "Some.Owner@example.test", Password: "FAKE-password"}); err != nil {
		t.Fatal(err)
	}
	check("sign-in", func() {
		if _, _, err := s.svc.AgentSignIn(ctx, testPeer, id, "shop"); err != nil {
			t.Error(err)
		}
	})
	check("page", func() {
		if _, err := s.svc.AgentPage(ctx, testPeer, id, "shop", PageAction{Do: "open", URL: "https://api.example.test/login"}); err != nil {
			t.Error(err)
		}
	})
	s.svc.idle.last.Store(1)
	if _, err := s.svc.AgentPage(ctx, testPeer, id, "shop", PageAction{Do: "read"}); err != nil || s.svc.idle.last.Load() == 1 {
		t.Errorf("reading a page did not count as use: %v", err)
	}
	s.svc.idle.last.Store(1)
	if !s.svc.LockIfIdle(ctx, limit) {
		t.Error("something still counts as under way")
	}
}

// A call that starts while the lock is being decided wins.
func TestCallBeginsWhileLocking(t *testing.T) {
	s, _ := newTestService(t)
	s.idle.last.Store(1)
	s.mu.RLock() // as a call does while it takes its key
	locked := make(chan bool)
	go func() { locked <- s.LockIfIdle(context.Background(), time.Minute) }()
	time.Sleep(100 * time.Millisecond)
	end := s.idle.begin()
	s.mu.RUnlock()
	if <-locked || s.Locked() {
		t.Fatal("cut off a call that had begun")
	}
	end()
}
