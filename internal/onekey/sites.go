package onekey

// Website links: what the user pastes when saving something. Nothing here
// contacts the site; it only works out sensible defaults from the address.

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"

	"1api.local/core/internal/redaction"
)

// authLogin marks a website login (username and password). It is not an auth
// style the proxy knows, so a login can never be used as an API key.
const authLogin = "login"

// Kinds of saved items.
const (
	KindAPI   = "api"
	KindLogin = "login"
)

func kindOf(auth string) string {
	if auth == authLogin {
		return KindLogin
	}
	return KindAPI
}

var (
	ErrBadLink     = errors.New("that link does not look right. Paste the full address, like https://github.com/login")
	ErrBadLogin    = errors.New("enter a password of 4 to 1024 characters, and a username of at most 320")
	ErrIsLogin     = errors.New("that is a website login, not an API key. Agents use it through 1Key's MCP server")
	ErrIsAPI       = errors.New("that is an API key, not a website login")
	ErrLoginNeedsW = errors.New("the username and password belong to a website: paste the link of its sign-in page")
)

// SiteGuess is what 1Key suggests for a pasted link.
type SiteGuess struct {
	Site     string `json:"site"`     // host of the link
	Name     string `json:"name"`     // suggested name
	Link     string `json:"link"`     // cleaned link
	Provider string `json:"provider"` // builtin provider or "custom"
	APIHost  string `json:"api_host"` // where an API key would be sent
	Auth     string `json:"auth"`
	Known    bool   `json:"known"` // the API address is known, not guessed
}

type apiSite struct{ provider, host, auth string }

// knownAPIs maps a website to where its API lives. The user sees and can
// change the address before saving.
var knownAPIs = map[string]apiSite{
	"openai.com": {provider: "openai"}, "chatgpt.com": {provider: "openai"},
	"anthropic.com": {provider: "anthropic"}, "claude.com": {provider: "anthropic"}, "claude.ai": {provider: "anthropic"},
	"aistudio.google.com": {provider: "gemini"}, "ai.google.dev": {provider: "gemini"}, "generativelanguage.googleapis.com": {provider: "gemini"},
	"openrouter.ai": {provider: "openrouter"},
	"github.com":    {host: "api.github.com"}, "kaggle.com": {host: "www.kaggle.com", auth: "basic"}, "huggingface.co": {host: "huggingface.co"},
	"groq.com": {host: "api.groq.com"}, "mistral.ai": {host: "api.mistral.ai"}, "deepseek.com": {host: "api.deepseek.com"},
	"stripe.com": {host: "api.stripe.com"}, "vercel.com": {host: "api.vercel.com"}, "notion.so": {host: "api.notion.com"}, "notion.com": {host: "api.notion.com"},
	"x.ai": {host: "api.x.ai"}, "cohere.com": {host: "api.cohere.com"}, "perplexity.ai": {host: "api.perplexity.ai"}, "replicate.com": {host: "api.replicate.com"},
	"cloudflare.com": {host: "api.cloudflare.com"}, "digitalocean.com": {host: "api.digitalocean.com"}, "resend.com": {host: "api.resend.com"},
	"together.ai": {host: "api.together.xyz"}, "together.xyz": {host: "api.together.xyz"}, "fireworks.ai": {host: "api.fireworks.ai"}, "ai21.com": {host: "api.ai21.com"}, "voyageai.com": {host: "api.voyageai.com"},
}

// cleanLink accepts an https link (or a bare address) to a public site name.
func cleanLink(link string) (*url.URL, error) {
	link = strings.TrimSpace(link)
	if link == "" || len(link) > 2048 || !utf8.ValidString(link) {
		return nil, ErrBadLink
	}
	if !strings.Contains(link, "://") {
		link = "https://" + link
	}
	u, err := url.Parse(link)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || (u.Port() != "" && u.Port() != "443") {
		return nil, ErrBadLink
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if !hostRE.MatchString(host) || len(host) > 253 || isIPLiteral(host) {
		return nil, ErrBadLink
	}
	u.Scheme, u.Host, u.Fragment, u.RawFragment = "https", host, "", ""
	if u.Path == "" {
		u.Path = "/"
	}
	return u, nil
}

// GuessSite suggests how to save what belongs to link.
func GuessSite(link string) (SiteGuess, error) {
	u, err := cleanLink(link)
	if err != nil {
		return SiteGuess{}, err
	}
	g := SiteGuess{Site: u.Host, Link: u.String(), Provider: "custom", APIHost: u.Host, Auth: "bearer"}
	for d := u.Host; strings.Contains(d, "."); d = d[strings.IndexByte(d, '.')+1:] {
		k, ok := knownAPIs[d]
		if !ok {
			continue
		}
		g.Known = true
		if spec, ok := builtinSpecs[k.provider]; ok {
			g.Provider, g.APIHost, g.Auth = spec.Provider, spec.Host, spec.Auth
		} else {
			g.APIHost = k.host
			if k.auth != "" {
				g.Auth = k.auth
			}
		}
		break
	}
	if strings.HasPrefix(u.Host, "api.") {
		g.APIHost = u.Host
	}
	if g.Provider != "custom" {
		g.Name = g.Provider
	} else {
		g.Name = nameFromHost(u.Host)
	}
	return g, nil
}

var plainPrefixes = []string{"www.", "api.", "login.", "accounts.", "account.", "auth.", "signin.", "app.", "id.", "sso.", "secure.", "my."}

// sharedHosts are names under which unrelated people have their sites.
var sharedHosts = map[string]bool{"vercel.app": true, "netlify.app": true, "github.io": true, "gitlab.io": true, "pages.dev": true, "workers.dev": true, "web.app": true,
	"firebaseapp.com": true, "herokuapp.com": true, "onrender.com": true, "fly.dev": true, "azurewebsites.net": true, "cloudfront.net": true, "amazonaws.com": true,
	"blogspot.com": true, "myshopify.com": true, "wordpress.com": true}

var countryEnding = regexp.MustCompile(`^[a-z]{2,3}\.[a-z]{2}$`)

// siteBase drops a leading www./login./... from a host.
func siteBase(host string) string {
	for _, p := range plainPrefixes {
		if rest, ok := strings.CutPrefix(host, p); ok && strings.Contains(rest, ".") {
			return rest
		}
	}
	return host
}

func nameFromHost(host string) string {
	host = siteBase(host)
	if i := strings.LastIndexByte(host, '.'); i > 0 {
		host = host[:i]
	}
	n := strings.Trim(strings.ReplaceAll(host, ".", "-"), "-")
	if n == "" || !(n[0] >= 'a' && n[0] <= 'z') {
		n = "site-" + n
	}
	return strings.TrimRight(n[:min(len(n), 40)], "-")
}

// sameSite reports whether an agent may open host in a page signed in to
// saved: that host, its base name, or anything below it.
func sameSite(saved, host string) bool {
	b := siteBase(saved)
	if sharedHosts[b] || countryEnding.MatchString(b) {
		b = saved
	}
	host = strings.ToLower(host)
	return host == saved || host == b || strings.HasSuffix(host, "."+b)
}

// loginSecret is what a website login encrypts. The link is inside, so it is
// as protected as the password.
type loginSecret struct {
	URL      string `json:"url"`
	Username string `json:"u"`
	Password string `json:"p"`
}

func (l loginSecret) check() error {
	if n := len(l.Password); n < 4 || n > 1024 || len(l.Username) > 320 || !utf8.ValidString(l.Password) || !utf8.ValidString(l.Username) || strings.ContainsAny(l.Username+l.Password, "\r\n\x00") {
		return ErrBadLogin
	}
	return nil
}

func (l loginSecret) register() {
	_ = redaction.RegisterSecretBytes([]byte(l.Password))
}

// AddLogin saves a website's username and password.
func (s *Service) AddLogin(ctx context.Context, name, link, username, password string) (KeyInfo, error) {
	if !nameRE.MatchString(name) {
		return KeyInfo{}, ErrBadName
	}
	u, err := cleanLink(link)
	if err != nil {
		return KeyInfo{}, err
	}
	l := loginSecret{URL: u.String(), Username: strings.TrimSpace(username), Password: password}
	if err := l.check(); err != nil {
		return KeyInfo{}, err
	}
	b, err := json.Marshal(l)
	if err != nil {
		return KeyInfo{}, ErrBadLogin
	}
	defer redaction.Wipe(b)
	l.register()
	return s.storeKey(ctx, name, ProviderSpec{Provider: "custom", Host: u.Host, Auth: authLogin}, b)
}

// EditLogin replaces the password, and the username unless it is empty.
func (s *Service) EditLogin(ctx context.Context, name, shownHost, username, password string) error {
	return s.replaceSecret(ctx, name, shownHost, func(k keyRow, old []byte) ([]byte, error) {
		if k.AuthStyle != authLogin {
			return nil, ErrIsAPI
		}
		var l loginSecret
		if json.Unmarshal(old, &l) != nil {
			return nil, ErrInternal
		}
		if u := strings.TrimSpace(username); u != "" {
			l.Username = u
		}
		l.Password = password
		if err := l.check(); err != nil {
			return nil, err
		}
		l.register()
		return json.Marshal(l)
	})
}
