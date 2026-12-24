package onekey

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"

	"1api.local/core/internal/gateway"
)

// Every API that 1Key knows can really be saved the way 1Key suggests.
func TestKnownAPIsCanBeSaved(t *testing.T) {
	s, _ := newTestService(t)
	for site, k := range knownAPIs {
		g, err := GuessSite("https://" + site + "/settings")
		if err != nil || !g.Known {
			t.Errorf("%s: %+v %v", site, g, err)
			continue
		}
		if (g.User != "") != (g.Auth == gateway.AuthBasic) {
			t.Errorf("%s: asks for a username it does not send, or the other way round: %+v", site, g)
		}
		if k.provider != "" {
			continue
		}
		name := strings.ReplaceAll(site, ".", "-")
		if _, err := s.AddKey(context.Background(), AddKeyRequest{Name: name, Provider: "custom", Host: g.APIHost, Auth: g.Auth, Username: g.Username + "x", Secret: []byte("0123456789abcdef")}); err != nil {
			t.Errorf("%s (%s, %s): %v", site, g.APIHost, g.Auth, err)
		}
	}
	for link, want := range map[string][2]string{
		"https://elevenlabs.io/app/settings":         {"api.elevenlabs.io", "header:xi-api-key"},
		"https://linear.app/acme/settings":           {"api.linear.app", "authorization"},
		"https://discord.com/developers":             {"discord.com", "authorization:Bot"},
		"https://abc.supabase.co":                    {"abc.supabase.co", "header:apikey"},
		"https://acme.openai.azure.com/":             {"acme.openai.azure.com", "header:api-key"},
		"https://home.openweathermap.org/api_keys":   {"api.openweathermap.org", "query:appid"},
		"https://acme.myshopify.com/admin":           {"acme.myshopify.com", "header:X-Shopify-Access-Token"},
		"https://console.deepgram.com/project/x/key": {"api.deepgram.com", "authorization:Token"},
	} {
		if g, err := GuessSite(link); err != nil || g.APIHost != want[0] || g.Auth != want[1] {
			t.Errorf("%s: %+v %v", link, g, err)
		}
	}
}

// Many websites show a key only once. A key that was saved with the wrong
// method or without its username can be put right without having it again.
func TestMethodCanBeChangedWithoutTheKey(t *testing.T) {
	b := newProjectBed(t)
	ctx := context.Background()
	add := func(name, auth, secret string) {
		if _, err := b.svc.AddKey(ctx, AddKeyRequest{Name: name, Provider: "custom", Host: "api.example.test", Auth: auth, Secret: []byte(secret)}); err != nil {
			t.Fatal(err)
		}
	}
	edit := func(name string, body map[string]any) int {
		body["host"] = "api.example.test"
		return b.page.do("POST", "keys/"+name+"/rotate", body, nil)
	}
	arrives := func(name, header, want string) {
		t.Helper()
		tok, _, err := b.svc.IssuePlaceholder(ctx, name, b.dir, 0)
		if err != nil {
			t.Fatal(err)
		}
		if st, body := callProxy(t, "http://127.0.0.1:"+strconv.Itoa(b.port)+"/"+name, tok); st != 200 {
			t.Fatalf("%d %s", st, body)
		}
		if got := b.up.Last().Header.Get(header); got != want {
			t.Errorf("%s: the website got %q in %s, want %q", name, got, header, want)
		}
	}
	add("tok", "bearer", "secret-0123456789")
	arrives("tok", "Authorization", "Bearer secret-0123456789")
	if edit("tok", map[string]any{"auth": "authorization:Bot"}) != 200 {
		t.Fatal("change")
	}
	arrives("tok", "Authorization", "Bot secret-0123456789")
	if edit("tok", map[string]any{"auth": "header:xi-api-key"}) != 200 {
		t.Fatal("change")
	}
	arrives("tok", "Xi-Api-Key", "secret-0123456789")
	// Now with the username that was forgotten, then with another one.
	if st := edit("tok", map[string]any{"auth": "basic"}); st != 400 {
		t.Fatalf("no username: %d", st)
	}
	if edit("tok", map[string]any{"auth": "basic", "username": "alice"}) != 200 {
		t.Fatal("change")
	}
	basic := func(s string) string { return "Basic " + base64.StdEncoding.EncodeToString([]byte(s)) }
	arrives("tok", "Authorization", basic("alice:secret-0123456789"))
	if edit("tok", map[string]any{"username": "bob"}) != 200 {
		t.Fatal("username alone")
	}
	arrives("tok", "Authorization", basic("bob:secret-0123456789"))
	if edit("tok", map[string]any{"auth": "bearer", "secret": "another-0123456789"}) != 200 {
		t.Fatal("both")
	}
	arrives("tok", "Authorization", "Bearer another-0123456789")

	// What must not work.
	for name, body := range map[string]map[string]any{
		"nothing":        {"username": ""},
		"the same":       {"auth": "bearer"},
		"no such method": {"auth": "header:Cookie"},
		"a login":        {"auth": "login"},
		"half a name":    {"auth": "basic", "username": "a:b"},
	} {
		if st := edit("tok", body); st != 400 {
			t.Errorf("%s: %d", name, st)
		}
	}
	if st := b.page.do("POST", "keys/tok/rotate", map[string]any{"host": "evil.example.test", "auth": "basic", "username": "x"}, nil); st == 200 {
		t.Error("another address")
	}
	if err := b.svc.EditKey(ctx, "openai", "api.openai.com", KeyEdit{Auth: "query:key"}); err != ErrOneMethod {
		t.Errorf("a provider 1Key knows has one method: %v", err)
	}
	if k, _, err := b.svc.loadKey(ctx, "openai"); err != nil || k.AuthStyle != "bearer" {
		t.Errorf("its method changed: %q %v", k.AuthStyle, err)
	}
	arrives("tok", "Authorization", "Bearer another-0123456789")
	rows, err := b.svc.Audit(ctx, 100)
	if err != nil || !slices.ContainsFunc(rows, func(e AuditEntry) bool { return e.Event == "onekey.key_method" && e.Details["key"] == "tok" }) {
		t.Errorf("not in the log: %v", err)
	}
	if v, _ := json.Marshal(rows); strings.Contains(string(v), "0123456789") || strings.Contains(string(v), "alice") {
		t.Error("the log says too much")
	}
	// It survives a lock, so all of it was written.
	b.svc.Lock()
	if b.page.open(testPass) != 200 {
		t.Fatal("open")
	}
	arrives("tok", "Authorization", "Bearer another-0123456789")
}

// An agent that gets a 401 is told what the user can do, not to ask for the key.
func TestRefusedKeyIsExplained(t *testing.T) {
	b := newSessionBed(t)
	b.allowSession(b.id)
	var r APIReply
	get := func(url string) {
		t.Helper()
		r = APIReply{}
		if err := b.cl.Do(context.Background(), "POST", "agent/request", map[string]any{"agent": b.id, "account": "openai", "request": map[string]string{"url": url}}, &r); err != nil {
			t.Fatal(err)
		}
	}
	get("/v1/error-key")
	if r.Status != 401 || !strings.Contains(r.Note, "Change") || !strings.Contains(r.Note, "Do not ask") {
		t.Errorf("%d %q", r.Status, r.Note)
	}
	get("/v1/models")
	if r.Status != 200 || r.Note != "" {
		t.Errorf("%d %q", r.Status, r.Note)
	}
}
