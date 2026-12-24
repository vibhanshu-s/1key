package onekey

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"1api.local/core/internal/browser"
)

// A website that signs people in at another address: the user is asked about
// that address, once, and nothing is typed there before.
func TestAnotherAddressIsAsked(t *testing.T) {
	if browser.Find() == "" {
		t.Skip("no Chromium browser installed")
	}
	ctx := context.Background()
	s, _ := agentStack(t)
	var mu sync.Mutex
	got := map[string]int{}
	web := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "POST":
			mu.Lock()
			if r.FormValue("a") == "owner@example.test" && r.FormValue("pw") == "FAKE-password" {
				got[r.Host]++
			}
			mu.Unlock()
			http.Redirect(w, r, "https://www.shop.test/home", 303)
		case r.Host == "www.shop.test" && r.URL.Path == "/login":
			http.Redirect(w, r, "https://id.company.test/login", 302)
		case r.URL.Path == "/login":
			fmt.Fprint(w, `<!doctype html><form method=post><input name=a type=email><input type=password name=pw><button>Sign in</button></form>`)
		default:
			fmt.Fprintf(w, "<!doctype html><h1>Orders</h1><p>at %s</p>", r.Host)
		}
	}))
	defer web.Close()
	b, err := browser.Launch(browser.Options{ProfileDir: filepath.Join(t.TempDir(), "p"), Headless: true, ExtraArgs: []string{"--host-resolver-rules=MAP * " + web.Listener.Addr().String(), "--ignore-certificate-errors"}})
	if err != nil {
		t.Fatal(err)
	}
	defer closeBrowser(t, b)
	s.svc.SetAgentHooks(nil, b.NewPage)
	if _, err := s.svc.AddLogin(ctx, "shop", "https://www.shop.test/login", LoginInput{Email: "owner@example.test", Password: "FAKE-password"}); err != nil {
		t.Fatal(err)
	}
	connect := func(program string) string {
		id, err := s.svc.ConnectAgent(ctx, testPeer, "a")
		if err != nil {
			t.Fatal(err)
		}
		s.svc.agents.byID[id].allowed["shop"] = true
		s.svc.agents.byID[id].program = program
		return id
	}
	s.svc.askPatience = 20 * time.Second
	answer := func(allow bool) chan AskInfo {
		c := make(chan AskInfo, 1)
		go func() {
			for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
				if _, asks := s.svc.Agents(ctx); len(asks) == 1 {
					mu.Lock()
					n := len(got)
					mu.Unlock()
					if n != 0 {
						t.Error("typed before the user answered")
					}
					if err := s.svc.Decide(ctx, asks[0].ID, Answer{Allow: allow, Also: []string{"other"}, Session: true}); err != nil {
						t.Error(err)
					}
					c <- asks[0]
					return
				}
			}
			c <- AskInfo{}
		}()
		return c
	}

	id := connect("one")
	c := answer(false)
	_, _, err = s.svc.AgentSignIn(ctx, testPeer, id, "shop")
	if q := <-c; q.Kind != KindAddress || q.To != "id.company.test" || q.Item != "shop" || q.Site != "www.shop.test" {
		t.Fatalf("%+v", q)
	}
	if err == nil || !strings.Contains(err.Error(), "did not allow") || !strings.Contains(err.Error(), "id.company.test") || len(got) != 0 {
		t.Fatalf("%v %v", err, got)
	}

	id = connect("two")
	c = answer(true)
	v, note, err := s.svc.AgentSignIn(ctx, testPeer, id, "shop")
	<-c
	if err != nil || !strings.Contains(v.Text, "Orders") || !strings.HasPrefix(note, "Signed in") || got["id.company.test"] != 1 {
		t.Fatalf("%q %q %v %v", v.Text, note, err, got)
	}
	as, _ := s.svc.Agents(ctx)
	for _, a := range as {
		for it := range a.Items {
			if it != "shop" {
				t.Errorf("shown as allowed: %q", it)
			}
		}
	}
	if a := s.svc.agents.byID[id].allowed; len(a) != 1 || !a["shop"] {
		t.Errorf("allowed: %v", a)
	}
	// The other address is part of the website now, any further one is not.
	if v, err := s.svc.AgentPage(ctx, testPeer, id, "shop", PageAction{Do: "open", URL: "https://id.company.test/me"}); err != nil || !strings.Contains(v.Text, "at id.company.test") {
		t.Errorf("%q %v", v.Text, err)
	}
	if _, err := s.svc.AgentPage(ctx, testPeer, id, "shop", PageAction{Do: "open", URL: "https://evil.test/"}); !errors.Is(err, ErrOtherSite) {
		t.Errorf("%v", err)
	}
	// Another agent is not a reason to ask again, nor is a changed password.
	if err := s.svc.EditLogin(ctx, "shop", "www.shop.test", LoginInput{Username: "owner"}); err != nil {
		t.Fatal(err)
	}
	id = connect("three")
	s.svc.askPatience = 0
	if _, _, err := s.svc.AgentSignIn(ctx, testPeer, id, "shop"); err != nil || got["id.company.test"] != 2 {
		t.Fatalf("%v %v", err, got)
	}
	l, err := s.svc.loginForCleaning(ctx, s.svc.agents.byID[id], "shop")
	if err != nil || !slices.Equal(l.Also, []string{"https://id.company.test"}) || l.Password != "FAKE-password" {
		t.Fatalf("%v %v", l.Also, err)
	}
	// Both answers are in the activity log.
	log, err := s.svc.Audit(ctx, 50)
	raw, _ := json.Marshal(log)
	if err != nil || strings.Count(string(raw), "onekey.address_allowed") != 1 || strings.Count(string(raw), "onekey.address_denied") != 1 {
		t.Errorf("%v %s", err, raw)
	}
}

// Only a sign-in form is worth a question, and an answer is for a login only.
func TestAddAddress(t *testing.T) {
	ctx := context.Background()
	s, _ := agentStack(t)
	if _, err := s.svc.AddKey(ctx, AddKeyRequest{Name: "openai", Provider: "openai", Secret: []byte("sk-testtesttesttest0012")}); err != nil {
		t.Fatal(err)
	}
	if err := s.svc.addAddress(ctx, moveAsk{"openai", "https://id.test"}); !errors.Is(err, ErrIsAPI) {
		t.Errorf("an API key got an address: %v", err)
	}
	if err := s.svc.addAddress(ctx, moveAsk{"nothing", "https://id.test"}); !errors.Is(err, ErrKeyNotFound) {
		t.Error(err)
	}
	if _, err := s.svc.AddLogin(ctx, "shop", "https://shop.test/", LoginInput{Username: "owner", Password: "FAKE-password"}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxAlso+3; i++ {
		if err := s.svc.addAddress(ctx, moveAsk{"shop", fmt.Sprintf("https://id%d.test", i)}); err != nil {
			t.Fatal(err)
		}
	}
	a := &agentSession{id: "x", allowed: map[string]bool{"shop": true}, ended: make(chan struct{})}
	s.svc.agents.byID = map[string]*agentSession{"x": a}
	if l, err := s.svc.loginForCleaning(ctx, a, "shop"); err != nil || len(l.Also) != maxAlso || l.Also[maxAlso-1] != fmt.Sprintf("https://id%d.test", maxAlso+2) {
		t.Fatalf("%v %v", l.Also, err)
	}
	s.svc.Lock()
	if err := s.svc.addAddress(ctx, moveAsk{"shop", "https://late.test"}); err == nil {
		t.Error("saved while locked")
	}
}
