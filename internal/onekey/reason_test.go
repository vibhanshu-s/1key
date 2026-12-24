package onekey

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestReasonIsPlainText(t *testing.T) {
	for in, want := range map[string]string{
		"Post the  release\n\nnotes":  "Post the release notes",
		"a\u202eb\u200bc\x1b[31m\x00": "abc [31m",
		"\u3164\u2800 \u115f":         "",
		"bad \xff bytes":              "bad bytes",
		"e\u0301\u0301\u0301\u0301":   "e\u0301\u0301",
		strings.Repeat("ü", 400):      strings.Repeat("ü", maxReason-1) + "…",
	} {
		if got := plainText(in, maxReason); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

// The question shows the agent's reason and the real first request, keeps both
// while it is open, and the log keeps the reason with the answer.
func TestReasonIsShownAndKept(t *testing.T) {
	ctx := context.Background()
	s, _ := agentStack(t)
	s.svc.askPatience = 300 * time.Millisecond
	if _, err := s.svc.AddKey(ctx, AddKeyRequest{Name: "openai", Provider: "openai", Secret: []byte("sk-FAKEFAKEFAKEFAKE0001")}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.svc.AddLogin(ctx, "shop", "https://api.example.test/login", LoginInput{Username: "me", Password: "FAKE-password"}); err != nil {
		t.Fatal(err)
	}
	cl, page := controlClient(t, s, ""), openPage(t, s, nil)
	if page.open(testPass) != 200 {
		t.Fatal("open")
	}
	var r struct{ Agent string }
	if err := cl.Do(ctx, "POST", "agent/connect", map[string]string{"name": "a"}, &r); err != nil {
		t.Fatal(err)
	}
	try := func(do, account, reason, addr string) {
		_ = cl.Do(ctx, "POST", "agent/"+do, agentCall{Agent: r.Agent, Account: account, Reason: reason, Request: APIRequest{Method: "post", URL: addr}}, nil)
	}
	asks := func() map[string]AskInfo {
		var st pageState
		page.do("GET", "state", nil, &st)
		out := map[string]AskInfo{}
		for _, a := range st.Asks {
			out[a.Item] = a
		}
		return out
	}
	try("request", "openai", "Write the\nsummary", "/v1/chat?token=private")
	try("request", "openai", "Something harmless", "/v1/other") // while the first is open
	try("signin", "shop", "", "")
	got := asks()
	if a := got["openai"]; a.Reason != "Write the summary" || a.First != "POST /v1/chat" {
		t.Errorf("%+v", a)
	}
	if a := got["shop"]; a.ID == "" || a.Reason != "" || a.First != "" {
		t.Errorf("%+v", a)
	}
	if page.do("POST", "asks/"+got["openai"].ID+"/allow", map[string]any{"passphrase": testPass}, nil) != 200 {
		t.Fatal("allow")
	}
	rows, err := s.svc.Audit(ctx, 5)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range rows {
		found = found || e.Event == "onekey.agent_allowed" && e.Details["reason"] == "Write the summary"
	}
	if !found {
		t.Errorf("not in the log: %+v", rows)
	}
}
