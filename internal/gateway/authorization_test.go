package gateway

import (
	"net/http"
	"strings"
	"testing"

	"1api.local/core/internal/mockupstream"
)

// APIs that want the key in Authorization with another word than Bearer, or
// with none, and those with a header of their own that does not start with X-.
func TestProxyOtherWaysOfSendingAKey(t *testing.T) {
	for style, c := range map[string]struct{ header, in, want string }{
		"authorization":        {"Authorization", testPH, testSecret},
		"authorization:Bot":    {"Authorization", "Bot " + testPH, "Bot " + testSecret},
		"authorization:Token":  {"Authorization", "token " + testPH, "Token " + testSecret},
		"header:xi-api-key":    {"Xi-Api-Key", testPH, testSecret},
		"header:PRIVATE-TOKEN": {"Private-Token", testPH, testSecret},
		"header:api-key":       {"Api-Key", testPH, testSecret},
		"header:apikey":        {"Apikey", testPH, testSecret},
	} {
		t.Run(style, func(t *testing.T) {
			e := newEnv(t, "api.example.test", style)
			// As the program of the provider sends it, and as 1Key itself does.
			for _, h := range []map[string]string{{c.header: c.in}, {"Authorization": "Bearer " + testPH}} {
				resp, body := e.do(t, http.MethodGet, "/prov/v1/x", h, "")
				if resp.StatusCode != 200 {
					t.Fatalf("status %d %s", resp.StatusCode, body)
				}
				r := e.up.Last()
				if r.Header.Get(c.header) != c.want || c.header != "Authorization" && r.Header.Get("Authorization") != "" {
					t.Fatalf("the website got %v", r.Header)
				}
				if strings.Contains(strings.Join(headerValues(r), " "), PlaceholderPrefix) {
					t.Fatal("placeholder forwarded")
				}
			}
			_, body := e.do(t, http.MethodGet, "/prov/v1/error-key", map[string]string{c.header: c.in}, "")
			assertNoSecret(t, "echo", body)
		})
	}
}

func headerValues(r mockupstream.Request) (out []string) {
	for _, vs := range r.Header {
		out = append(out, vs...)
	}
	return out
}

// A key takes its stand-in only in its own place, or in a usual one.
func TestOtherAuthorizationWordsBelongToTheirKeys(t *testing.T) {
	for style, in := range map[string]string{AuthBearer: "Bot " + testPH, "authorization:Bot": "Token " + testPH, "authorization": "Bot " + testPH, "header:xi-api-key": testPH} {
		e := newEnv(t, "api.example.test", style)
		resp, body := e.do(t, http.MethodGet, "/prov/v1/x", map[string]string{"Authorization": in}, "")
		if resp.StatusCode != 400 || len(e.up.Requests()) != 0 {
			t.Errorf("%s took %q: %d %s", style, strings.Fields(in)[0], resp.StatusCode, body)
		}
	}
	e := newEnv(t, "api.example.test", "authorization:Bot")
	for _, in := range []string{"Bot x " + testPH, "Bot " + testPH + " x", "Bot x" + testPH, "Bot " + testPH + "," + testPH, "B(t " + testPH} {
		if resp, _ := e.do(t, http.MethodGet, "/prov/v1/x", map[string]string{"Authorization": in}, ""); resp.StatusCode != 400 {
			t.Errorf("%q: %d", in, resp.StatusCode)
		}
	}
	if len(e.up.Requests()) != 0 {
		t.Error("something was sent")
	}
}

func TestAuthorizationStylesAreLimited(t *testing.T) {
	for in, want := range map[string]string{"authorization": "authorization", "authorization:Bot": "authorization:Bot", "header:Xi-API-Key": "header:Xi-Api-Key"} {
		if got, err := ParseAuthStyle(in); err != nil || got.String() != want {
			t.Errorf("%s: %v %v", in, got, err)
		}
	}
	for _, bad := range []string{"authorization:", "authorization:Bearer", "authorization:basic", "authorization:Digest", "authorization:Negotiate", "authorization:NTLM", "authorization:AWS4-HMAC-SHA256",
		"authorization:a b", "authorization:a.b", "authorization:1", "authorization:" + strings.Repeat("a", 31), "Authorization", "header:Token", "header:Authorization", "header:Secret", "header:Api-Version"} {
		if _, err := ParseAuthStyle(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
