package browser

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"mime"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// swapper keeps the real password out of the web page. The page is given a
// random stand-in; when the page sends it, the real password takes its place
// in the outgoing request. That happens in the main browser process, which
// other programs could never open, and only for requests to the website the
// login was saved for. The page and the helper process showing it never hold
// the password.
type swapper struct {
	p       *Page
	host    string   // of the saved link
	also    []string // hosts of Login.Also
	standIn string
	real    string
	swapped atomic.Int32
	off     func()
}

func newStandIn() (string, error) {
	b := make([]byte, 14)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "aA1" + hex.EncodeToString(b), nil // reads the same in every encoding
}

func (p *Page) startSwap(ctx context.Context, host, standIn, real string) (*swapper, error) {
	s := &swapper{p: p, host: host, standIn: standIn, real: real}
	s.off = p.b.onEvent(func(session, method string, params json.RawMessage) {
		if session == p.session && method == "Fetch.requestPaused" {
			go s.paused(params)
		}
	})
	if err := p.call(ctx, "Fetch.enable", map[string]any{"patterns": []map[string]string{ // what can carry a sign-in
		{"urlPattern": "*", "resourceType": "Document"}, {"urlPattern": "*", "resourceType": "XHR"}, {"urlPattern": "*", "resourceType": "Fetch"}}}, nil); err != nil {
		s.off()
		return nil, err
	}
	return s, nil
}

func (s *swapper) stop() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = s.p.call(ctx, "Fetch.disable", nil, nil) // lets anything still waiting continue
	s.off()
}

func (s *swapper) paused(params json.RawMessage) {
	var e struct {
		ID      string `json:"requestId"`
		Request struct {
			URL     string            `json:"url"`
			Headers map[string]string `json:"headers"`
			Post    string            `json:"postData"`
			Parts   []struct {
				Bytes []byte `json:"bytes"`
			} `json:"postDataEntries"`
		} `json:"request"`
	}
	if json.Unmarshal(params, &e) != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	next := func(method string, more map[string]any) {
		more["requestId"] = e.ID
		_ = s.p.call(ctx, method, more, nil)
	}
	var body []byte
	for _, x := range e.Request.Parts {
		body = append(body, x.Bytes...)
	}
	if len(body) == 0 {
		body = []byte(e.Request.Post)
	}
	home := s.home(e.Request.URL)
	if bytes.Contains(body, []byte(s.standIn)) && home {
		kind := ""
		for n, v := range e.Request.Headers {
			if strings.EqualFold(n, "Content-Type") {
				kind, _, _ = mime.ParseMediaType(v)
			}
		}
		body = bytes.ReplaceAll(body, []byte(s.standIn), []byte(encodeFor(kind, body, s.real)))
		s.swapped.Add(1)
		next("Fetch.continueRequest", map[string]any{"postData": base64.StdEncoding.EncodeToString(body)})
		clear(body)
		return
	}
	// A redirect can carry an already swapped request on to somewhere else.
	if !home && len(body) > 0 {
		for _, k := range []string{"", "application/x-www-form-urlencoded", "application/json"} {
			if bytes.Contains(body, []byte(encodeFor(k, nil, s.real))) {
				next("Fetch.failRequest", map[string]any{"errorReason": "BlockedByClient"})
				return
			}
		}
	}
	next("Fetch.continueRequest", map[string]any{})
}

// home reports whether the password may go to this address: the saved website
// or one the user allowed for this login, and never without encryption.
func (s *swapper) home(to string) bool {
	u, err := url.Parse(to)
	return err == nil && u.Scheme == s.p.scheme && (near(u.Host, s.host) || slices.ContainsFunc(s.also, func(h string) bool { return near(u.Host, h) }))
}

// encodeFor writes the password the way a request body of this kind needs.
func encodeFor(kind string, body []byte, real string) string {
	switch {
	case kind == "application/x-www-form-urlencoded":
		return url.QueryEscape(real)
	case strings.Contains(kind, "json"), kind != "multipart/form-data" && json.Valid(body) && len(body) > 0:
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		if enc.Encode(real) != nil {
			return ""
		}
		j := strings.TrimSpace(b.String())
		return j[1 : len(j)-1] // without the quotes around it, and only those
	}
	return real
}

var (
	countryEnding = regexp.MustCompile(`^[a-z]{2,3}\.[a-z]{2}$`)
	sharedEnding  = regexp.MustCompile(`(^|\.)(vercel\.app|netlify\.app|github\.io|gitlab\.io|pages\.dev|workers\.dev|web\.app|firebaseapp\.com|herokuapp\.com|onrender\.com|fly\.dev|azurewebsites\.net|cloudfront\.net|amazonaws\.com|blogspot\.com|myshopify\.com|wordpress\.com)$`)
)

// near is the same rule as near in page.js.
func near(a, b string) bool {
	a, b = strings.ToLower(strings.TrimSuffix(a, ":443")), strings.ToLower(strings.TrimSuffix(b, ":443"))
	if a == b || strings.HasSuffix(a, "."+b) || strings.HasSuffix(b, "."+a) {
		return true
	}
	_, x, ok1 := strings.Cut(a, ".")
	_, y, ok2 := strings.Cut(b, ".")
	return ok1 && ok2 && x == y && strings.Contains(x, ".") && !countryEnding.MatchString(x) && !sharedEnding.MatchString(x)
}
