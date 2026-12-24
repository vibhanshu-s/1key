package onekey

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"1api.local/core/internal/browser"
)

// Each test here stands for a finding of the second strict review of
// 2026-12-22, or for a fault it planted that no test noticed.

func allowedAgent(t *testing.T, s *stack, items ...string) string {
	t.Helper()
	id, err := s.svc.ConnectAgent(context.Background(), testPeer, "a")
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		s.svc.agents.byID[id].allowed[it] = true
	}
	return id
}

func askAPI(t *testing.T, s *stack, id string, q APIRequest) APIReply {
	t.Helper()
	var r APIReply
	if err := controlClient(t, s, "").Do(context.Background(), http.MethodPost, "agent/request", agentCall{Agent: id, Account: "openai", Request: q}, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

// The window and agents get whole answers however much there is.
func TestLongAnswersArriveWhole(t *testing.T) {
	s, _ := agentStack(t)
	p := openPage(t, s, nil)
	p.open(testPass)
	addTestKey(t, s.svc, "openai")
	for i := 0; i < 99; i++ {
		addTestKey(t, s.svc, fmt.Sprintf("key%d", i))
	}
	var ks []KeyInfo
	if c := p.do("GET", "keys", nil, &ks); c != 200 || len(ks) != 100 {
		t.Errorf("saved items: %d, %d of 100", c, len(ks))
	}
	for i := 0; i < 250; i++ {
		s.svc.AuditEvent(context.Background(), "onekey.auto_locked", map[string]any{"n": i})
	}
	var es []AuditEntry
	if c := p.do("GET", "audit?limit=300", nil, &es); c != 200 || len(es) != 300 {
		t.Errorf("activity: %d, %d of 300", c, len(es))
	}
	id := allowedAgent(t, s, "openai")
	for _, n := range []int{100, 9000, 500000} {
		if r := askAPI(t, s, id, APIRequest{Method: "POST", URL: "/v1/repeat", Body: strings.Repeat("x", n)}); r.Status != 200 || len(r.Body) != n {
			t.Errorf("an answer of %d characters came as %d", n, len(r.Body))
		}
	}
	// An answer is not damaged because some password is an ordinary word.
	if _, err := s.svc.AddLogin(context.Background(), "word", "https://api.example.test/login", LoginInput{Username: "me", Password: "active"}); err != nil {
		t.Fatal(err)
	}
	ks = nil
	if p.do("GET", "keys", nil, &ks); len(ks) != 101 || ks[0].Status != "active" {
		t.Errorf("%d items, first %+v", len(ks), ks[:min(1, len(ks))])
	}
}

// What an agent gets back must not depend on items it may not use: it could
// try out passwords that way.
func TestAgentCannotTryOutOtherPasswords(t *testing.T) {
	s, _ := agentStack(t)
	addTestKey(t, s.svc, "openai")
	if _, err := s.svc.AddLogin(context.Background(), "bank", "https://api.example.test/login", LoginInput{Username: "somebody@x.test", Password: "834177"}); err != nil {
		t.Fatal(err)
	}
	id := allowedAgent(t, s, "openai")
	for _, guess := range []string{"111111x834176x222222", "111111x834177x222222"} {
		if r := askAPI(t, s, id, APIRequest{Method: "POST", URL: "/v1/repeat", Body: guess}); r.Body != guess {
			t.Errorf("%s came back as %s", guess, r.Body)
		}
	}
}

func TestAgentCannotAskForParts(t *testing.T) {
	s, _ := agentStack(t)
	addTestKey(t, s.svc, "openai")
	askAPI(t, s, allowedAgent(t, s, "openai"), APIRequest{URL: "/v1/models", Headers: map[string]string{"range": "bytes=0-9", "If-Range": "x", "X-Mine": "1"}})
	if h := s.up.Last().Header; h.Get("Range") != "" || h.Get("If-Range") != "" || h.Get("X-Mine") != "1" {
		t.Errorf("sent %v", h)
	}
}

func TestAgentSessionEnds(t *testing.T) {
	ctx := context.Background()
	s, _ := agentStack(t)
	c := &clock{t: time.Now()}
	s.svc.now = c.now
	addTestKey(t, s.svc, "openai")
	id := allowedAgent(t, s, "openai")
	c.t = c.t.Add(agentLife - time.Minute)
	if _, err := s.svc.agent(testPeer, id); err != nil {
		t.Fatalf("ended early: %v", err)
	}
	c.t = c.t.Add(time.Minute)
	if _, err := s.svc.agent(testPeer, id); !errors.Is(err, ErrNoAgent) {
		t.Errorf("still works after %v: %v", agentLife, err)
	}
	if as, _ := s.svc.Agents(ctx); len(as) != 0 {
		t.Error("still listed")
	}
}

// Expiring an item ends its permissions: a new one of that name asks again.
func TestExpiredItemKeepsNoPermission(t *testing.T) {
	ctx := context.Background()
	s, _ := agentStack(t)
	addTestKey(t, s.svc, "openai")
	id := allowedAgent(t, s, "openai")
	if err := s.svc.RevokeKey(ctx, "openai"); err != nil {
		t.Fatal(err)
	}
	if s.svc.isAllowed(s.svc.agents.byID[id], "openai") {
		t.Error("the agent is still allowed to use it")
	}
}

// signedIn returns a stack with the login "shop" and an agent signed in to it.
func signedIn(t *testing.T) (*stack, *agentSession, string) {
	t.Helper()
	if browser.Find() == "" {
		t.Skip("no Chromium browser installed")
	}
	ctx := context.Background()
	s, _ := agentStack(t)
	b, err := browser.Launch(browser.Options{ProfileDir: filepath.Join(t.TempDir(), "p"), Headless: true, ExtraArgs: []string{"--host-resolver-rules=MAP *:443 " + s.up.Addr(), "--ignore-certificate-errors"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeBrowser(t, b) })
	s.svc.SetAgentHooks(nil, b.NewPage)
	if _, err := s.svc.AddLogin(ctx, "shop", "https://api.example.test/login", LoginInput{Username: "alice.owner@example.test", Password: "FAKE-old-password-1"}); err != nil {
		t.Fatal(err)
	}
	id := allowedAgent(t, s, "shop")
	v, _, err := s.svc.AgentSignIn(ctx, testPeer, id, "shop")
	if err != nil || !strings.Contains(v.Text, "Signed in") || strings.Contains(v.Title+v.Text, "alice") {
		t.Fatalf("%+v %v", v, err)
	}
	return s, s.svc.agents.byID[id], id
}

// A page that was signed in with a login shows it. Once the login is edited
// or expired it could no longer be removed from the page, so the page ends,
// and the agent has to ask again.
func TestChangedLoginEndsItsPages(t *testing.T) {
	ctx := context.Background()
	for name, change := range map[string]func(*Service) error{
		"edit": func(s *Service) error {
			return s.EditLogin(ctx, "shop", "api.example.test", LoginInput{Username: "bob@example.test", Password: "FAKE-new-password-2"})
		},
		"expire": func(s *Service) error { return s.RevokeKey(ctx, "shop") },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, a, id := signedIn(t)
			p := a.pages["shop"]
			// The change writes the time last, in its own transaction: by then
			// the permission must be gone.
			var during atomic.Bool
			clock := s.svc.now
			s.svc.now = func() time.Time {
				during.Store(s.svc.isAllowed(a, "shop"))
				return clock()
			}
			if err := change(s.svc); err != nil {
				t.Fatal(err)
			}
			if during.Load() {
				t.Error("still allowed while the login changes")
			}
			if v, err := s.svc.AgentPage(ctx, testPeer, id, "shop", PageAction{Do: "read"}); err == nil {
				t.Errorf("the agent still reads the page: %+v", v)
			}
			if s.svc.isAllowed(a, "shop") {
				t.Error("the old permission still stands")
			}
			for end := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
				if _, err := p.Read(ctx); err != nil {
					break // closed
				}
				if time.Now().After(end) {
					t.Fatal("the page stays open")
				}
			}
		})
	}
}

// A page that was read just before locking does not reach the agent after it.
func TestLockWhilePageIsCleaned(t *testing.T) {
	s, _, id := signedIn(t)
	s.svc.onCleaned = s.svc.Lock
	if v, err := s.svc.AgentPage(context.Background(), testPeer, id, "shop", PageAction{Do: "read"}); err == nil || v.Text != "" {
		t.Errorf("given out after locking: %+v %v", v, err)
	}
}

func TestCleanedView(t *testing.T) {
	l := loginSecret{URL: "https://shop.test/join/Ab12Cd34Ef?invite=zq81hd02kx&next=dashboard&t=secretword", Username: "alice.owner@example.test", Password: "correct horse battery"}
	c := newLoginCleaner(l)
	v := c.view(browser.View{URL: l.URL + "&page=2", Title: "Hi " + l.Username, Text: "dashboard zq81hd02kx https://shop.test/join/Ab12Cd34Ef " + l.Password})
	for _, w := range []string{"zq81hd02kx", "Ab12Cd34Ef", "secretword"} {
		if strings.Contains(v.URL+v.Text, w) {
			t.Errorf("part of the saved link is shown: %+v", v)
		}
	}
	if strings.Contains(v.Title, "alice") || strings.Contains(v.Text, "horse") {
		t.Errorf("login shown: %+v", v)
	}
	if !strings.HasPrefix(v.Text, "dashboard ") || !strings.Contains(v.URL, "page=2") || !strings.HasPrefix(v.URL, "https://shop.test/join/") {
		t.Errorf("too much removed: %+v", v)
	}
	if got := c.address("https://shop.test/orders?page=3"); got != "https://shop.test/orders?page=3" {
		t.Errorf("changed an ordinary address: %s", got)
	}
	// However the website writes the link's values into an address.
	for _, a := range []string{"https://shop.test/x?return=%2Fjoin%3Finvite%3Dsecretword", "https://shop.test/x#t=secretword", "https://shop.test/x?t=SecretWord", "https://shop.test/x?r=%252Fa%253Ft%253D%2573ecretword"} {
		if got := c.address(a); !strings.Contains(got, removedMark) || strings.Contains(strings.ToLower(got), "ecretword") {
			t.Errorf("%s: %s", a, got)
		}
	}
	f := newLoginCleaner(loginSecret{URL: "https://shop.test/#invite=fragmentword"})
	if got := f.address("https://shop.test/?invite=fragmentword"); strings.Contains(got, "fragmentword") {
		t.Errorf("part of the saved link after #: %s", got)
	}
	// A page cut in the middle of the login: the start of it must not stay.
	v = c.view(browser.View{Cut: true, Text: strings.Repeat("x", 30000) + " correct horse bat"})
	if strings.Contains(v.Text, "correct") || len(v.Text) < 5000 {
		t.Errorf("%d characters left, login start shown: %v", len(v.Text), strings.Contains(v.Text, "correct"))
	}
}

// A page is only cleaned with the genuine record; if that was tampered with,
// the agent gets nothing.
func TestCleaningNeedsTheGenuineRecord(t *testing.T) {
	ctx := context.Background()
	s, _ := agentStack(t)
	if _, err := s.svc.AddLogin(ctx, "shop", "https://api.example.test/login", LoginInput{Username: "me@x.test", Password: "FAKE-password"}); err != nil {
		t.Fatal(err)
	}
	a := s.svc.agents.byID[allowedAgent(t, s, "shop")]
	if _, err := s.svc.loginForCleaning(ctx, a, "shop"); err != nil {
		t.Fatal(err)
	}
	tamper(t, s.svc, `UPDATE onekey_keys SET upstream_host='evil.example.test' WHERE name='shop'`)
	if l, err := s.svc.loginForCleaning(ctx, a, "shop"); !errors.Is(err, ErrNoItem) || l.Password != "" {
		t.Errorf("used a tampered record: %v", err)
	}
}

// Locking stops a sign-in that is under way.
func TestLockStopsSignIn(t *testing.T) {
	if browser.Find() == "" {
		t.Skip("no Chromium browser installed")
	}
	ctx := context.Background()
	s, _ := agentStack(t)
	b, err := browser.Launch(browser.Options{ProfileDir: filepath.Join(t.TempDir(), "p"), Headless: true, ExtraArgs: []string{"--host-resolver-rules=MAP *:443 " + s.up.Addr(), "--ignore-certificate-errors"}})
	if err != nil {
		t.Fatal(err)
	}
	defer closeBrowser(t, b)
	s.svc.SetAgentHooks(nil, b.NewPage)
	if _, err := s.svc.AddLogin(ctx, "shop", "https://api.example.test/login", LoginInput{Username: "me@x.test", Password: "FAKE-password"}); err != nil {
		t.Fatal(err)
	}
	id := allowedAgent(t, s, "shop")
	reached, release := make(chan bool, 100), make(chan bool)
	slow := func() { // only the website itself: the browser also asks for things
		for _, r := range s.up.Requests() {
			if r.Path == "/login" {
				reached <- true
				<-release
				return
			}
		}
	}
	s.up.During.Store(&slow)
	done := make(chan error, 1)
	go func() { _, _, err := s.svc.AgentSignIn(ctx, testPeer, id, "shop"); done <- err }()
	select {
	case <-reached:
	case <-time.After(20 * time.Second):
		close(release)
		t.Fatal("the website was not asked")
	}
	s.svc.Lock()
	s.up.During.Store(nil)
	close(release) // only now the website shows its form
	select {
	case err := <-done:
		if err == nil {
			t.Error("signed in although locked")
		}
	case <-time.After(30 * time.Second):
		t.Error("the sign-in went on after locking")
	}
	time.Sleep(500 * time.Millisecond)
	for _, r := range s.up.Requests() {
		if r.Path == "/check" {
			t.Error("the password was sent after locking")
		}
	}
}

// ---- damaged and interrupted data ----

// TestKilledChild is the program that TestKilledProgramKeepsData kills.
func TestKilledChild(t *testing.T) {
	dir := os.Getenv("ONEKEY_TEST_KILL_DIR")
	if dir == "" {
		t.Skip("only run by TestKilledProgramKeepsData")
	}
	ctx := context.Background()
	s, err := Open(ctx, dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	do := os.Getenv("ONEKEY_TEST_KILL_DO")
	if do != "open" {
		if err := s.Unlock(ctx, []byte(testPass)); err != nil {
			t.Fatal(err)
		}
	}
	add := func(i int) {
		if _, err := s.AddKey(ctx, AddKeyRequest{Name: fmt.Sprintf("more%d", i), Provider: "openai", Secret: []byte("FAKE-abcdef-1")}); err != nil {
			t.Fatal(err)
		}
	}
	if do == "close" {
		for i := 0; i < 5; i++ {
			add(i)
		}
	}
	fmt.Println("GO")
	switch do {
	case "write":
		for i := 0; ; i++ {
			add(i)
			fmt.Println("SAVED")
		}
	case "close":
		_ = s.Close()
	case "passphrase":
		_ = s.ChangePassphrase(ctx, []byte(testPass), []byte(nextPass))
	case "replace":
		s.Lock()
		_ = Setup(ctx, dir, []byte(nextPass), Options{Replace: true, Release: func() error { err := s.Close(); fmt.Println("NOW"); return err }})
	}
	time.Sleep(time.Hour)
}

// Killed at any moment, whatever it is doing, 1Key opens the next time with
// everything that was saved. ONEKEY_TEST_KILLS sets how often each is tried.
func TestKilledProgramKeepsData(t *testing.T) {
	ctx := context.Background()
	base, _ := newTestService(t)
	secret := addTestKey(t, base, "shop")
	if err := base.Close(); err != nil {
		t.Fatal(err)
	}
	kills, _ := strconv.Atoi(os.Getenv("ONEKEY_TEST_KILLS"))
	if kills == 0 {
		kills = 4
	}
	for do, most := range map[string]time.Duration{"open": 0, "unlock": 0, "write": 300 * time.Millisecond, "close": 30 * time.Millisecond, "passphrase": 900 * time.Millisecond, "replace": 25 * time.Millisecond} {
		t.Run(do, func(t *testing.T) {
			t.Parallel()
			olds, news := 0, 0
			for i := 0; i < kills; i++ {
				dir := filepath.Join(t.TempDir(), "d")
				if err := os.CopyFS(dir, os.DirFS(base.dir)); err != nil {
					t.Fatal(err)
				}
				c := exec.Command(os.Args[0], "-test.run", "^TestKilledChild$")
				c.Env = append(os.Environ(), "ONEKEY_TEST_KILL_DIR="+dir, "ONEKEY_TEST_KILL_DO="+do)
				out, _ := c.StdoutPipe()
				if err := c.Start(); err != nil {
					t.Fatal(err)
				}
				start := "GO"
				if do == "replace" {
					start = "NOW"
				}
				lines, saved, ready := bufio.NewScanner(out), 0, false
				for !ready && lines.Scan() {
					ready = lines.Text() == start
				}
				if !ready {
					t.Fatal("the child did not start")
				}
				time.AfterFunc(most*time.Duration(i)/time.Duration(kills), func() { _ = c.Process.Kill() })
				for lines.Scan() {
					if lines.Text() == "SAVED" {
						saved++
					}
				}
				_ = c.Wait()

				if err := SettleReplace(dir); err != nil {
					t.Fatal(err)
				}
				s, err := Open(ctx, dir, Options{})
				if err != nil {
					t.Errorf("kill %d: %v", i, err)
					continue
				}
				err = s.Unlock(ctx, []byte(testPass))
				if errors.Is(err, ErrWrongPassphrase) && (do == "passphrase" || do == "replace") {
					news++
					err = s.Unlock(ctx, []byte(nextPass))
				} else {
					olds++
				}
				if err != nil {
					t.Errorf("kill %d: unlock: %v", i, err)
				} else if ks, err := s.ListKeys(ctx); err != nil {
					t.Error(err)
				} else if do == "replace" && len(ks) == 0 {
					asideFile(t, dir, DBFileName)
				} else if want := map[string]int{"write": saved, "close": 5}[do]; len(ks) < 1+want || savedSecret(t, s, "shop") != secret {
					t.Errorf("kill %d: %d items, want at least %d", i, len(ks), 1+want)
				}
				if n, err := s.VerifyAudit(ctx); err != nil {
					t.Errorf("kill %d: activity log after %d entries: %v", i, n, err)
				}
				_ = s.Close()
			}
			t.Logf("%d with the old state, %d with the new", olds, news)
		})
	}
}

// If any file of the old 1Key cannot be moved, it stays usable as it was.
func TestFailedReplaceKeepsTheOldOne(t *testing.T) {
	ctx := context.Background()
	base, _ := newTestService(t)
	secret := addTestKey(t, base, "shop")
	if err := base.Close(); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{DBFileName, channelFile, DBFileName + "-integrity.v1.json", filepath.Join("keys", kekItemFile)} {
		t.Run(filepath.Base(f), func(t *testing.T) {
			t.Parallel()
			dir := filepath.Join(t.TempDir(), "d")
			if err := os.CopyFS(dir, os.DirFS(base.dir)); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
				t.Skip(err)
			}
			free := makeUnwritable(t, dir, filepath.Join(dir, f))
			err := Setup(ctx, dir, []byte(nextPass), Options{Replace: true})
			free()
			if err == nil {
				t.Skip("the file could be moved all the same")
			}
			s, err := Open(ctx, dir, Options{})
			if err != nil {
				t.Fatalf("the old 1Key was fine before: %v", err)
			}
			defer s.Close()
			if err := s.Unlock(ctx, []byte(testPass)); err != nil {
				t.Fatal(err)
			}
			if savedSecret(t, s, "shop") != secret {
				t.Error("not the same any more")
			}
		})
	}
	t.Run("an error after the move", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "d")
		if err := os.CopyFS(dir, os.DirFS(base.dir)); err != nil {
			t.Fatal(err)
		}
		// The keys go in before the datastore: without them nothing changes.
		err := install(dir, Options{Replace: true}, func(tmp string) error {
			return os.WriteFile(filepath.Join(tmp, DBFileName), []byte("new"), 0o600)
		})
		if err == nil {
			t.Fatal("installed a 1Key without keys")
		}
		s, err := Open(ctx, dir, Options{})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if err := s.Unlock(ctx, []byte(testPass)); err != nil {
			t.Fatal(err)
		}
	})
}

// A replacement that stopped after any of its steps is taken back, also when
// taking it back is interrupted itself; a finished one stays.
func TestSettleReplace(t *testing.T) {
	ctx := context.Background()
	base, _ := newTestService(t)
	if err := base.Close(); err != nil {
		t.Fatal(err)
	}
	opens := func(dir, pass string) {
		t.Helper()
		s, err := Open(ctx, dir, Options{})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if err := s.Unlock(ctx, []byte(pass)); err != nil {
			t.Fatal(err)
		}
	}
	stopped := func(steps int) (dir, part string) {
		dir = filepath.Join(t.TempDir(), "d")
		if err := os.CopyFS(dir, os.DirFS(base.dir)); err != nil {
			t.Fatal(err)
		}
		part = filepath.Join(dir, asidePrefix+"2026-12-22-abcdefab"+partSuffix)
		_ = os.Mkdir(part, 0o700)
		for _, f := range installFiles[:steps] {
			_ = os.Rename(filepath.Join(dir, f), filepath.Join(part, f))
		}
		return dir, part
	}
	for steps := 0; steps <= len(installFiles); steps++ {
		dir, part := stopped(steps)
		if steps == len(installFiles) { // some of the new one is in place
			_ = os.CopyFS(filepath.Join(dir, "keys"), os.DirFS(filepath.Join(part, "keys")))
			_ = os.WriteFile(filepath.Join(dir, "keys", kekItemFile), []byte("new"), 0o600)
		}
		if err := SettleReplace(dir); err != nil {
			t.Fatal(err)
		}
		opens(dir, testPass)
		if _, err := os.Stat(part); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("after %d steps: %v", steps, err)
		}
	}

	dir, part := stopped(len(installFiles))
	free := makeUnwritable(t, part, filepath.Join(part, "keys", kekItemFile))
	err := SettleReplace(dir)
	free()
	if err == nil {
		t.Log("not held on this system")
	}
	if err := SettleReplace(dir); err != nil {
		t.Fatal(err)
	}
	opens(dir, testPass)

	dir, _ = stopped(len(installFiles))
	if err := os.CopyFS(filepath.Join(dir, "x"), os.DirFS(base.dir)); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"keys", DBFileName} {
		if err := os.Rename(filepath.Join(dir, "x", f), filepath.Join(dir, f)); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.RemoveAll(filepath.Join(dir, "x"))
	if err := SettleReplace(dir); err != nil {
		t.Fatal(err)
	}
	opens(dir, testPass)
	asideFile(t, dir, DBFileName)
	if left, _ := filepath.Glob(filepath.Join(dir, "*"+partSuffix)); len(left) > 0 {
		t.Errorf("still marked as unfinished: %v", left)
	}
}

// The right passphrase with a key item that belongs to another 1Key: that is
// damage, and must not be called a wrong passphrase.
func TestDamageIsNotCalledAWrongPassphrase(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestService(t)
	other := t.TempDir()
	if err := Init(ctx, other, []byte(nextPass)); err != nil {
		t.Fatal(err)
	}
	s.Lock()
	b, err := os.ReadFile(filepath.Join(other, "keys", rootItemFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, "keys", rootItemFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Unlock(ctx, []byte("something else entirely")); !errors.Is(err, ErrWrongPassphrase) {
		t.Errorf("wrong passphrase: %v", err)
	}
	if err := s.Unlock(ctx, []byte(testPass)); !errors.Is(err, ErrDamaged) {
		t.Errorf("right passphrase: %v", err)
	}
}

// A damaged settings file costs the settings, not 1Key.
func TestDamagedSettings(t *testing.T) {
	dir := t.TempDir()
	for in, port := range map[string]int{"": DefaultProxyPort, "{broken": DefaultProxyPort, `{"proxy_port":0}`: DefaultProxyPort, `{"proxy_port":4790,"lock_minutes":"x"}`: DefaultProxyPort, `{"proxy_port":4790}`: 4790} {
		_ = os.WriteFile(configPath(dir), []byte(in), 0o600)
		if c, err := LoadConfig(dir); err != nil || c.ProxyPort != port || c.LockMinutes != 0 {
			t.Errorf("%q: %+v %v", in, c, err)
		}
	}
}

func asideFile(t *testing.T, dir, f string) {
	t.Helper()
	if got, _ := filepath.Glob(filepath.Join(dir, asidePrefix+"*", f)); len(got) != 1 {
		t.Errorf("%s was not kept: %v", f, got)
	}
}

// Setup can stop at any moment; the next one must simply work.
func TestInterruptedSetup(t *testing.T) {
	ctx := context.Background()
	made := t.TempDir()
	if err := Init(ctx, made, []byte(testPass)); err != nil {
		t.Fatal(err)
	}
	for name, stop := range map[string]func(dir, tmp string){
		"before the datastore was complete": func(_, tmp string) { _ = os.WriteFile(filepath.Join(tmp, DBFileName), []byte("SQL"), 0o600) },
		"before anything was moved":         func(_, tmp string) { _ = os.CopyFS(tmp, os.DirFS(made)) },
		"before the datastore was moved": func(dir, tmp string) {
			_ = os.CopyFS(tmp, os.DirFS(made))
			_ = os.Rename(filepath.Join(tmp, "keys"), filepath.Join(dir, "keys"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			tmp := filepath.Join(dir, setupPrefix+"abcdefabcdef")
			_ = os.Mkdir(tmp, 0o700)
			stop(dir, tmp)
			if IsInitialized(dir) || HasRemains(dir) {
				t.Fatal("counts as set up or damaged")
			}
			if err := Init(ctx, dir, []byte(nextPass)); err != nil {
				t.Fatal(err)
			}
			s, err := Open(ctx, dir, Options{})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if err := s.Unlock(ctx, []byte(nextPass)); err != nil {
				t.Fatal(err)
			}
			if left, _ := filepath.Glob(filepath.Join(dir, setupPrefix+"*")); len(left) > 0 {
				t.Errorf("left behind: %v", left)
			}
		})
	}
	t.Run("a failure leaves nothing", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "new")
		err := install(dir, Options{}, func(tmp string) error {
			_ = os.WriteFile(filepath.Join(tmp, DBFileName), []byte("half"), 0o600)
			return ErrInternal
		})
		if _, serr := os.Stat(dir); !errors.Is(err, ErrInternal) || !errors.Is(serr, os.ErrNotExist) {
			t.Errorf("%v, folder: %v", err, serr)
		}
	})
}

// Copies of the data made for a backup do not survive a crash.
func TestCrashedBackupLeavesNoCopy(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestService(t)
	dir := s.dir
	_ = s.Close()
	for _, k := range []string{"-backup-", "-trial-", "-setup-"} {
		d := filepath.Join(dir, DBFileName+k+"abcdefabcdef")
		if k == "-backup-" {
			_ = os.WriteFile(d, []byte("copy"), 0o600)
			continue
		}
		_ = os.Mkdir(d, 0o700)
		_ = os.WriteFile(filepath.Join(d, DBFileName), []byte("copy"), 0o600)
	}
	n, err := Open(ctx, dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if left, _ := filepath.Glob(filepath.Join(dir, "*-abcdefabcdef")); len(left) > 0 {
		t.Errorf("left: %v", left)
	}
}

func TestDamagedDataCanBeReplaced(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestService(t)
	secret := addTestKey(t, s, "shop")
	_, data := madeBackup(t, s)
	good := t.TempDir()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(filepath.Join(good, "x"), os.DirFS(s.dir)); err != nil {
		t.Fatal(err)
	}
	for name, breakIt := range map[string]func(dir string){
		"datastore overwritten": func(dir string) {
			p := filepath.Join(dir, DBFileName)
			b, _ := os.ReadFile(p)
			for i := 4096; i < 12288 && i < len(b); i++ {
				b[i] = 0xff
			}
			_ = os.WriteFile(p, b, 0o600)
		},
		"datastore empty":   func(dir string) { _ = os.WriteFile(filepath.Join(dir, DBFileName), nil, 0o600) },
		"datastore gone":    func(dir string) { _ = os.Remove(filepath.Join(dir, DBFileName)) },
		"key item gone":     func(dir string) { _ = os.Remove(filepath.Join(dir, "keys", kekItemFile)) },
		"key item rubbish":  func(dir string) { _ = os.WriteFile(filepath.Join(dir, "keys", kekItemFile), []byte("{}"), 0o600) },
		"root item rubbish": func(dir string) { _ = os.WriteFile(filepath.Join(dir, "keys", rootItemFile), nil, 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "d")
			if err := os.CopyFS(dir, os.DirFS(filepath.Join(good, "x"))); err != nil {
				t.Fatal(err)
			}
			breakIt(dir)
			n, err := Open(ctx, dir, Options{})
			if err == nil {
				err = n.Unlock(ctx, []byte(testPass))
				defer n.Close()
			}
			if !errors.Is(err, ErrDamaged) {
				t.Fatalf("must say it is damaged: %v", err)
			}
			o := Options{Replace: true}
			if n != nil {
				o.Release = n.Close
			}
			r, err := Restore(ctx, dir, data, []byte(testPass), o)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			if savedSecret(t, r, "shop") != secret {
				t.Error("not restored")
			}
			if name != "datastore gone" {
				asideFile(t, dir, DBFileName)
			}
			asideFile(t, dir, "keys")
		})
	}
}

// Through the window: replacing is asked for on purpose, never happens to an
// open 1Key, and nobody is let into the new one without its passphrase.
func TestReplaceInWindow(t *testing.T) {
	s, _ := agentStack(t)
	addTestKey(t, s.svc, "old")
	_, data := madeBackup(t, s.svc)
	dir := s.svc.dir
	renew := func(build func(Options) (*Service, error)) (*Service, error) {
		n, err := build(Options{Replace: true, Release: s.ctl.service().Close})
		if err == nil {
			t.Cleanup(func() { _ = n.Close() })
		}
		return n, err
	}
	s.ctl.SetApp(AppOptions{
		Setup: func(ctx context.Context, pass []byte, _ bool) (*Service, error) {
			return renew(func(o Options) (*Service, error) {
				if err := Setup(ctx, dir, pass, o); err != nil {
					return nil, err
				}
				n, err := Open(ctx, dir, Options{})
				if err == nil {
					err = n.Unlock(ctx, pass)
				}
				return n, err
			})
		},
		Restore: func(ctx context.Context, data, pass []byte, _ bool) (*Service, error) {
			return renew(func(o Options) (*Service, error) { return Restore(ctx, dir, data, pass, o) })
		},
	})
	p, q := openPage(t, s, nil), openPage(t, s, nil)
	p.open(testPass)
	q.open(testPass)
	setup := func(replace bool) int {
		return p.do("POST", "setup", map[string]any{"passphrase": nextPass, "replace": replace}, nil)
	}
	if c := setup(true); c != 400 {
		t.Fatalf("replaced an open 1Key: %d", c)
	}
	s.ctl.service().Lock()
	if c := setup(false); c != 400 {
		t.Fatalf("replaced without being asked to: %d", c)
	}
	if c := setup(true); c != 200 {
		t.Fatalf("start again: %d", c)
	}
	var ks []KeyInfo
	if c := p.do("GET", "keys", nil, &ks); c != 200 || len(ks) != 0 {
		t.Fatalf("not empty: %d %v", c, ks)
	}
	if c := q.do("GET", "keys", nil, nil); c != 401 {
		t.Errorf("a page opened for the old 1Key can read the new one: %d", c)
	}
	asideFile(t, dir, DBFileName)
	s.ctl.service().Lock()
	restore := map[string]any{"passphrase": testPass, "replace": true, "data": data}
	if c := q.do("POST", "restore", restore, nil); c != 200 {
		t.Fatalf("restore: %d", c)
	}
	if q.do("GET", "keys", nil, &ks); len(ks) != 1 {
		t.Errorf("restored %v", ks)
	}
	// Damage found while unlocking: the window is told.
	s.ctl.service().Lock()
	_ = os.WriteFile(filepath.Join(dir, "keys", kekItemFile), []byte("{}"), 0o600)
	var st pageState
	if c := q.open(testPass); c < 400 {
		t.Fatal("opened damaged data")
	}
	if q.do("GET", "state", nil, &st); !st.Damaged || st.Setup || st.Open {
		t.Errorf("%+v", st)
	}
	if c := q.do("POST", "restore", restore, nil); c != 200 {
		t.Fatalf("restore over damaged data: %d", c)
	}
	st = pageState{}
	if q.do("GET", "state", nil, &st); st.Damaged || !st.Open {
		t.Errorf("%+v", st)
	}
}

func TestChangePort(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "d")
	if err := ChangePort(dir, 4790); err != nil {
		t.Fatal(err)
	}
	if err := Init(context.Background(), dir, []byte(testPass)); err != nil {
		t.Fatal(err)
	}
	if cfg, err := LoadConfig(dir); err != nil || cfg.ProxyPort != 4790 {
		t.Errorf("%+v %v", cfg, err)
	}
	other := t.TempDir()
	_ = os.WriteFile(filepath.Join(other, "thesis.txt"), nil, 0o600)
	if ChangePort(other, 4790) == nil {
		t.Error("wrote into someone else's folder")
	}
}

// A question nobody answers goes away by itself.
func TestQuestionsEnd(t *testing.T) {
	ctx := context.Background()
	s, _ := agentStack(t)
	if _, err := s.svc.AddKey(ctx, AddKeyRequest{Name: "openai", Provider: "openai", Secret: []byte("sk-testtesttesttest0011")}); err != nil {
		t.Fatal(err)
	}
	var c struct{ Agent string }
	cl := controlClient(t, s, "")
	if err := cl.Do(ctx, "POST", "agent/connect", map[string]string{"name": "a"}, &c); err != nil {
		t.Fatal(err)
	}
	_ = cl.Do(ctx, "POST", "agent/request", agentCall{Agent: c.Agent, Account: "openai", Request: APIRequest{URL: "/v1/models"}}, nil)
	_, asks := s.svc.Agents(ctx)
	if len(asks) != 1 {
		t.Fatalf("questions: %v", asks)
	}
	clock := s.svc.now
	s.svc.now = func() time.Time { return clock().Add(askLife + time.Second) }
	if _, left := s.svc.Agents(ctx); len(left) != 0 {
		t.Errorf("still asked: %v", left)
	}
	if err := s.svc.Decide(ctx, asks[0].ID, Answer{Allow: true}); err == nil {
		t.Error("an old question was answered")
	}
}
