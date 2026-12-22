package onekey

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"sync"
	"testing"
)

// Someone records everything the command line and 1Key say to each other, and
// later gets the channel key (and so the passphrase). The records stay closed.
func TestRecordedCallsStayClosed(t *testing.T) {
	ctx := context.Background()
	s := newStack(t)
	to, _ := url.Parse(s.ctlSrv.URL)
	var mu sync.Mutex
	var bodies [][]byte
	relay := httputil.NewSingleHostReverseProxy(to)
	keep := func(r io.ReadCloser) io.ReadCloser {
		b, _ := io.ReadAll(r)
		mu.Lock()
		bodies = append(bodies, b)
		mu.Unlock()
		return io.NopCloser(bytes.NewReader(b))
	}
	relay.ModifyResponse = func(r *http.Response) error { r.Body = keep(r.Body); return nil }
	tap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = keep(r.Body)
		r.Host = to.Host
		relay.ServeHTTP(w, r)
	}))
	defer tap.Close()
	cl, err := NewClient(RunInfo{ControlAddr: tap.Listener.Addr().String(), ControlToken: s.ctlTok})
	if err != nil {
		t.Fatal(err)
	}
	if err := cl.Authenticate(ctx, s.svc.dir, []byte(testPass)); err != nil {
		t.Fatal(err)
	}
	const secret = "sk-recorded-secret-000001"
	if err := cl.Do(ctx, "POST", "keys", addKeyBody{Name: "openai", Provider: "openai", Secret: secret}, nil); err != nil {
		t.Fatal(err)
	}
	if len(bodies) != 4 {
		t.Fatalf("%d messages recorded", len(bodies))
	}
	var ch challengeReply
	var ask, answer sealedEnvelope
	mustJSON(t, bodies[1], &ch)
	mustJSON(t, bodies[2], &ask)
	mustJSON(t, bodies[3], &answer)
	// With the channel key the thief can open 1Key's greeting, no more.
	if _, err := unseal(cl.key, helloLabel+ch.Challenge, ch.Hello); err != nil {
		t.Fatalf("control: %v", err)
	}
	_, other, err := answerHello(cl.key, ch.Challenge, ch.Hello)
	if err != nil {
		t.Fatal(err)
	}
	for name, k := range map[string][]byte{"channel key": cl.key, "a new agreement": other.request, "a new agreement's reply key": other.reply} {
		if _, err := unseal(k, reqSealLabel+ch.Challenge, ask.Data); err == nil {
			t.Errorf("%s opens the request", name)
		}
		if _, err := unseal(k, replyLabel(ch.Challenge, ask.Data), answer.Data); err == nil {
			t.Errorf("%s opens the answer", name)
		}
	}
	s.ctl.mu.Lock()
	left := len(s.ctl.challenges)
	s.ctl.mu.Unlock()
	if left != 0 {
		t.Error("1Key kept its part after the call")
	}
}

// Nobody can go back to calls without a key of their own, change the
// agreement, or use a page's challenge for the command line.
func TestNoWayAroundTheCallKey(t *testing.T) {
	ctx := context.Background()
	s := newStack(t)
	cl := controlClient(t, s, testPass)
	plain := controlClient(t, s, "")
	req := []byte(`{"method":"POST","path":"lock"}`)
	begin := func() (ch challengeReply, part []byte, k callKeys) {
		t.Helper()
		if err := plain.send(ctx, "POST", "challenge", nil, &ch); err != nil {
			t.Fatal(err)
		}
		part, k, err := answerHello(cl.key, ch.Challenge, ch.Hello)
		if err != nil {
			t.Fatal(err)
		}
		return ch, part, k
	}
	refused := func(name string, e sealedEnvelope) {
		t.Helper()
		if err := plain.send(ctx, "POST", "sealed", e, nil); err == nil || s.svc.Locked() {
			t.Errorf("%s: accepted", name)
		}
	}
	ch, _, _ := begin()
	old, _ := seal(cl.key, reqSealLabel+ch.Challenge, req)
	refused("the channel key alone", sealedEnvelope{Challenge: ch.Challenge, Data: old})
	ch, part, k := begin()
	data, _ := seal(k.request, reqSealLabel+ch.Challenge, req)
	bad := bytes.Clone(part)
	bad[len(bad)-1] ^= 1
	refused("a changed part", sealedEnvelope{Challenge: ch.Challenge, Part: bad, Data: data})
	ch, part, k = begin()
	data, _ = seal(k.reply, reqSealLabel+ch.Challenge, req)
	refused("the answer's key", sealedEnvelope{Challenge: ch.Challenge, Part: part, Data: data})
	id, _, err := s.ctl.newChallenge(nil)
	if err != nil {
		t.Fatal(err)
	}
	old, _ = seal(cl.key, reqSealLabel+id, req)
	refused("a page's challenge", sealedEnvelope{Challenge: id, Data: old})

	// Without the channel key there is no agreement at all.
	ch, _, _ = begin()
	wrong := bytes.Repeat([]byte{7}, 32)
	if _, _, err := answerHello(wrong, ch.Challenge, ch.Hello); err == nil {
		t.Error("answered without the channel key")
	}
	ch, part, k = begin() // control
	data, _ = seal(k.request, reqSealLabel+ch.Challenge, req)
	if err := plain.send(ctx, "POST", "sealed", sealedEnvelope{Challenge: ch.Challenge, Part: part, Data: data}, nil); err != nil || !s.svc.Locked() {
		t.Errorf("control: %v", err)
	}
}

func mustJSON(t *testing.T, b []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
}
