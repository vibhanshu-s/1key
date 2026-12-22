package onekey

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"1api.local/core/internal/gateway"
)

const standIn = "1k_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// Replacing a key with its own stand-in, copied from .env, would destroy the
// real key: 1Key holds the only copy.
func TestRotateRefusesPlaceholder(t *testing.T) {
	ctx := context.Background()
	s := newStack(t)
	const real, basic = "sk-realkey-not-real-000000000000", "me:pass-not-real-0000"
	if _, err := s.svc.AddKey(ctx, AddKeyRequest{Name: "openai", Provider: "openai", Secret: []byte(real)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.svc.AddKey(ctx, AddKeyRequest{Name: "two", Provider: "custom", Host: "api.example.test", Auth: gateway.AuthBasic, Secret: []byte(basic)}); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][3]string{{"openai", "api.openai.com", standIn}, {"openai", "api.openai.com", "  " + standIn + "\n"}, {"two", "api.example.test", "me:" + standIn}} {
		if err := s.svc.RotateKey(ctx, c[0], c[1], []byte(c[2])); !errors.Is(err, ErrIsPlaceholder) {
			t.Errorf("%s: %v", c[0], err)
		}
	}
	// The real key is still there and works.
	tok, _, err := s.svc.IssuePlaceholder(ctx, "openai", t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("GET", s.proxy.URL+"/openai/v1/models", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := s.up.Last().Header.Get("Authorization"); got != "Bearer "+real {
		t.Error("the provider no longer gets the real key")
	}
	if err := s.svc.RotateKey(ctx, "openai", "api.openai.com", []byte("sk-another-not-real-00000000")); err != nil {
		t.Errorf("a real key: %v", err)
	}
}

// Agents fill in fields they do not use: "json": null means no JSON body.
func TestNullJSONIsNoBody(t *testing.T) {
	ctx := context.Background()
	s, _ := agentStack(t)
	if _, err := s.svc.AddKey(ctx, AddKeyRequest{Name: "openai", Provider: "openai", Secret: []byte("sk-realkey-not-real-000000000000")}); err != nil {
		t.Fatal(err)
	}
	cl := controlClient(t, s, "")
	var r struct{ Agent string }
	if err := cl.Do(ctx, "POST", "agent/connect", map[string]string{"name": "a"}, &r); err != nil {
		t.Fatal(err)
	}
	call := func(json any) (APIReply, error) {
		var out APIReply
		err := cl.Do(ctx, "POST", "agent/request", map[string]any{"agent": r.Agent, "account": "openai",
			"request": map[string]any{"url": "/v1/echo-key", "method": "POST", "body": "text", "json": json}}, &out)
		return out, err
	}
	if _, err := call(map[string]any{}); err == nil || err.Error() != "send json or body, not both" {
		t.Fatalf("both: %v", err)
	}
	if _, err := call(nil); err == nil || err.Error() != ErrAskPending.Error() {
		t.Fatalf("null: %v", err)
	}
}

func TestHalfAnAnswerIsMarkedForAgents(t *testing.T) {
	r := &cappedReply{h: http.Header{}}
	_, _ = r.Write([]byte("half"))
	var w http.ResponseWriter = r
	in, ok := w.(interface{ BrokeOff() })
	if !ok {
		t.Fatal("the proxy cannot tell this reply that the answer broke off")
	}
	if in.BrokeOff(); !r.more {
		t.Error("not marked as incomplete")
	}
}

// A setup or restore that fails takes the service away while other calls run.
// They must get an answer; without one service per call this crashed 1Key.
func TestServiceTakenAwayDuringCalls(t *testing.T) {
	s := newStack(t)
	page := pageRef{sid: "s", csrf: "c"}
	s.ctl.mu.Lock()
	s.ctl.sessions["s"] = session{expires: time.Now().Add(time.Hour), pages: []pageKeys{{csrf: "c", opened: s.svc.lockCount.Load() + 1}}}
	s.ctl.mu.Unlock()
	ctx := context.WithValue(context.Background(), pageRefKey{}, page)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				s.ctl.svcp.Store(nil)
				s.ctl.svcp.Store(s.svc)
			}
		}
	}()
	end := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(end) {
		for _, path := range []string{"state?active=1", "status", "keys", "runs", "placeholders", "settings"} {
			w := httptest.NewRecorder()
			r := httptest.NewRequestWithContext(ctx, "GET", "/api/"+path, nil)
			name, _, _ := strings.Cut(path, "?")
			s.ctl.handleAPI(w, r, name, callerSealedDashboard)
			if w.Code >= 500 {
				t.Fatalf("%s: %d %s", path, w.Code, w.Body)
			}
		}
	}
	close(stop)
	wg.Wait()
}
