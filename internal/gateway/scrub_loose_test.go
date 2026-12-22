package gateway

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"html"
	"math/rand/v2"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// spell writes each character of s in a random spelling some program uses.
func spell(s string, r *rand.Rand) string {
	var out strings.Builder
	for _, c := range s {
		hex := func(f string, v ...any) string {
			x := fmt.Sprintf(f, v...)
			if r.IntN(2) == 0 {
				i := strings.IndexAny(x, "uUxX%#") + 1
				x = x[:i] + strings.ToUpper(x[i:])
			}
			return x
		}
		var x string
		switch r.IntN(9) {
		case 0:
			x = hex(`\u%04x`, c)
			if c > 0xffff {
				a, b := utf16.EncodeRune(c)
				x = hex(`\u%04x`, a) + hex(`\u%04x`, b)
			}
		case 1:
			x = fmt.Sprintf("&#%d;", c)
		case 2:
			x = hex("&#x%04x;", c)
		case 3:
			for _, b := range []byte(string(c)) {
				x += hex("%%%02x", b)
			}
		case 4:
			x = html.EscapeString(string(c))
		case 5:
			x = strings.ReplaceAll(fmt.Sprintf(`\u%04x`, c), `\`, `\\`) // JSON in JSON
			if c > 0xffff {
				x = string(c)
			}
		case 6:
			x = strings.ReplaceAll(html.EscapeString(string(c)), "&", `\u0026`)
		case 7:
			x = url.QueryEscape(url.QueryEscape(string(c)))
		default:
			x = string(c)
		}
		out.WriteString(x)
	}
	return out.String()
}

func TestScrubEverySpelling(t *testing.T) {
	secrets := []string{`q7Zt+K2mFAKE/9xwR+uV3b==`, `fake"Key7Zt'9x&wR<2>uV3b`, `fake\Key\\7Zt%25x&#43;`, "GrüneTanne€77😀x", "aaaaaaaaaaab", `\\\\\\\\\\\\`}
	fixed := []string{`q7Zt\u002BK2mFAKE/9xwR\u002buV3b==`, `q7Zt&plus;K2mFAKE&sol;9xwR&#43;uV3b&equals;&#61`, `q7Zt%2BK2mFAKE%252F9xwR\x2BuV3b\u003d\u{3d}`}
	r := rand.New(rand.NewPCG(1, 2))
	for _, secret := range secrets {
		needles := scrubNeedles([]byte(secret), AuthSlot{Kind: "bearer"})
		texts := []string{}
		if secret == secrets[0] {
			texts = append(texts, fixed...)
		}
		for range 300 {
			texts = append(texts, spell(secret, r))
		}
		for _, x := range texts {
			in := `{"error":"key ` + x + ` is wrong & 100% \n"}`
			want := `{"error":"key ` + string(markerForAll(needles)) + ` is wrong & 100% \n"}`
			if got := scrubStringNeedles(in, needles); got != want {
				t.Fatalf("%q written as %q:\n got %q", secret, x, got)
			}
			var out bytes.Buffer
			w := newMultiScrubWriter(&out, needles)
			for rest := []byte(in); len(rest) > 0; { // in pieces of any size
				n := min(1+r.IntN(9), len(rest))
				if _, err := w.Write(rest[:n]); err != nil {
					t.Fatal(err)
				}
				if err := w.flushSafe(); err != nil {
					t.Fatal(err)
				}
				rest = rest[n:]
			}
			if err := w.Close(); err != nil || out.String() != want {
				t.Fatalf("%q in pieces: %q %v", x, out.String(), err)
			}
		}
	}
}

// Everything made from a Basic login, in both base64 alphabets.
func TestScrubBasicSpellings(t *testing.T) {
	secret := "owner:Gr\u00fcne??>>Tanne77~~"
	needles := scrubNeedles([]byte(secret), AuthSlot{Kind: "basic"})
	for _, x := range []string{`Gr\u00fcne??>>Tanne77~~`, `Gr\u00FCne??\u003E\u003ETanne77~~`,
		base64.URLEncoding.EncodeToString([]byte(secret)), base64.RawURLEncoding.EncodeToString([]byte(secret)),
		strings.NewReplacer("+", `\u002B`, "/", `\/`, "=", "&#61;").Replace(base64.StdEncoding.EncodeToString([]byte(secret)))} {
		if got := scrubStringNeedles("<"+x+">", needles); got != "<"+string(markerForAll(needles))+">" {
			t.Errorf("%s: %s", x, got)
		}
	}
}

// Ordinary text comes through unchanged and at once, and text made to be slow
// is not.
func TestScrubLeavesTheRest(t *testing.T) {
	needles := scrubNeedles([]byte(`sk+abc/def"ghi\\\\jkl`), AuthSlot{Kind: "bearer"})
	text := "data: {\"a\":\"100% \\u00e4 &amp; \\\\ &nbsp; %zz &#x; \\ud83d sk+abc/deX\"}\n\n"
	var out bytes.Buffer
	w := newMultiScrubWriter(&out, needles)
	_, _ = w.Write([]byte(text))
	_ = w.flushSafe()
	if out.String() != text {
		t.Errorf("not passed on at once: %q", out.String())
	}
	_ = w.Close()
	for _, x := range []string{`\`, `%25`, `&amp;`, `&`, `sk+abc/def"ghi\\\\jk`, `&#0`, `\u005c`} {
		in := strings.Repeat(x, 1<<20/len(x))
		start := time.Now()
		if got := scrubStringNeedles(in, needles); got != in {
			t.Errorf("%q changed", x)
		}
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("%q: %v for 1 MB", x, d)
		} else {
			t.Logf("%q: %v", x, d)
		}
	}
}
