package onekey

import (
	"context"
	"testing"
	"time"
)

// Where 1Key has no window, `1key allow` answers for the user. It needs the
// passphrase for that very answer, just as the window does.
func TestAnswerInTerminal(t *testing.T) {
	ctx := context.Background()
	s, _ := agentStack(t)
	s.ctl.app.Terminal = true
	if _, err := s.svc.AddKey(ctx, AddKeyRequest{Name: "openai", Provider: "openai", Secret: []byte("sk-testtesttesttest0012")}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.svc.AddLogin(ctx, "shop", "https://api.example.test/login", LoginInput{Username: "me", Password: "FAKE-password"}); err != nil {
		t.Fatal(err)
	}
	token, sealed := controlClient(t, s, ""), controlClient(t, s, testPass)
	var c struct{ Agent string }
	if err := token.Do(ctx, "POST", "agent/connect", map[string]string{"name": "a"}, &c); err != nil {
		t.Fatal(err)
	}
	call := func() error {
		return token.Do(ctx, "POST", "agent/request", agentCall{Agent: c.Agent, Account: "openai", Request: APIRequest{URL: "/v1/models"}}, nil)
	}
	asks := func(cl *Client) []AskInfo {
		t.Helper()
		var qs []AskInfo
		if err := cl.Do(ctx, "GET", "asks", nil, &qs); err != nil {
			t.Fatal(err)
		}
		return qs
	}
	pass := map[string]string{"passphrase": testPass}

	// Websites cannot be opened: the user is not even asked.
	for _, do := range []string{"signin", "page"} {
		if err := token.Do(ctx, "POST", "agent/"+do, agentCall{Agent: c.Agent, Account: "shop"}, nil); err == nil || err.Error() != ErrNoPages.Error() {
			t.Fatalf("%s: %v", do, err)
		}
	}
	if qs := asks(token); len(qs) != 0 {
		t.Fatalf("asked for nothing: %+v", qs)
	}

	n := s.up.Count()
	if err := call(); err == nil || err.Error() != ErrAskPending.Error() {
		t.Fatal(err)
	}
	qs := asks(sealed)
	if len(qs) != 1 || qs[0].Item != "openai" || len(asks(token)) != 1 || asks(token)[0] != qs[0] {
		t.Fatalf("%+v", qs)
	}
	at := "asks/" + qs[0].ID
	// The control token, which every program of the user can read, is not
	// enough, even with the passphrase, and neither is the channel without it.
	for _, verb := range []string{"/allow", "/deny"} {
		if err := token.send(ctx, "POST", at+verb, pass, nil); err == nil {
			t.Fatal("the control token could answer: " + verb)
		}
	}
	for i, wrong := range []any{nil, map[string]string{"passphrase": ""}, map[string]string{"passphrase": "not-the-passphrase"}} {
		if err := sealed.Do(ctx, "POST", at+"/allow", wrong, nil); err == nil {
			t.Fatalf("allowed with %v", wrong)
		}
		time.Sleep(500*time.Millisecond<<i + 200*time.Millisecond) // the wait after a wrong one grows
	}
	if s.up.Count() != n {
		t.Fatal("used before permission")
	}
	if err := sealed.Do(ctx, "POST", at+"/allow", pass, nil); err != nil {
		t.Fatal(err)
	}
	if err := call(); err != nil || s.up.Count() != n+1 {
		t.Fatalf("after allowing: %v", err)
	}

	s.svc.forgetItem("openai")
	_ = call()
	if err := sealed.Do(ctx, "POST", "asks/"+asks(sealed)[0].ID+"/deny", nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := call(); err == nil || err.Error() != ErrDenied.Error() {
		t.Fatal(err)
	}

	// Answering an old question does not open a locked 1Key.
	s.svc.Lock()
	if err := sealed.Do(ctx, "POST", at+"/allow", pass, nil); err == nil || !s.svc.Locked() {
		t.Fatalf("an answer unlocked 1Key: %v", err)
	}
}
