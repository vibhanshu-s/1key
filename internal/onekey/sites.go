package onekey

// Website links: what the user pastes when saving something. Nothing here
// contacts the site; it only works out sensible defaults from the address.

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"slices"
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
	ErrBadLogin    = errors.New("enter a password of 4 to 1024 characters, and a username and email address of at most 320 each")
	ErrBadEmail    = errors.New("that is not an email address. If it is your username, put it in the username box")
	ErrNoChange    = errors.New("fill in what should change")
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
	Known    bool   `json:"known"`    // the API address is known, not guessed
	User     string `json:"user"`     // what the website calls the username that goes with the key
	Username string `json:"username"` // that username, where it is the same for everybody
}

type apiSite struct{ provider, host, auth, user, username string }

// knownAPIs maps a website to where its API lives. The user sees and can
// change the address before saving.
var knownAPIs = map[string]apiSite{
	"openai.com": {provider: "openai"}, "chatgpt.com": {provider: "openai"},
	"anthropic.com": {provider: "anthropic"}, "claude.com": {provider: "anthropic"}, "claude.ai": {provider: "anthropic"},
	"aistudio.google.com": {provider: "gemini"}, "ai.google.dev": {provider: "gemini"}, "generativelanguage.googleapis.com": {provider: "gemini"},
	"openrouter.ai": {provider: "openrouter"},
	"github.com":    {host: "api.github.com"}, "kaggle.com": {host: "www.kaggle.com", auth: "basic", user: "Kaggle username"}, "huggingface.co": {host: "huggingface.co"},
	"groq.com": {host: "api.groq.com"}, "mistral.ai": {host: "api.mistral.ai"}, "deepseek.com": {host: "api.deepseek.com"},
	"stripe.com": {host: "api.stripe.com"}, "vercel.com": {host: "api.vercel.com"}, "notion.so": {host: "api.notion.com"}, "notion.com": {host: "api.notion.com"},
	"x.ai": {host: "api.x.ai"}, "cohere.com": {host: "api.cohere.com"}, "perplexity.ai": {host: "api.perplexity.ai"}, "replicate.com": {host: "api.replicate.com"},
	"cloudflare.com": {host: "api.cloudflare.com"}, "digitalocean.com": {host: "api.digitalocean.com"}, "resend.com": {host: "api.resend.com"},
	"together.ai": {host: "api.together.xyz"}, "together.xyz": {host: "api.together.xyz"}, "fireworks.ai": {host: "api.fireworks.ai"}, "ai21.com": {host: "api.ai21.com"}, "voyageai.com": {host: "api.voyageai.com"},
	"airtable.com": {host: "api.airtable.com"}, "asana.com": {host: "app.asana.com"}, "calendly.com": {host: "api.calendly.com"}, "cerebras.ai": {host: "api.cerebras.ai"}, "firecrawl.dev": {host: "api.firecrawl.dev"},
	"gitlab.com": {host: "gitlab.com"}, "hubspot.com": {host: "api.hubapi.com"}, "jina.ai": {host: "api.jina.ai"}, "netlify.com": {host: "api.netlify.com"}, "paystack.com": {host: "api.paystack.co"},
	"render.com": {host: "api.render.com"}, "sendgrid.com": {host: "api.sendgrid.com"}, "sentry.io": {host: "sentry.io"}, "slack.com": {host: "slack.com"}, "stability.ai": {host: "api.stability.ai"},
	"tavily.com": {host: "api.tavily.com"}, "todoist.com": {host: "api.todoist.com"}, "typeform.com": {host: "api.typeform.com"},
	// Keys that go somewhere else than behind "Bearer".
	"elevenlabs.io": {host: "api.elevenlabs.io", auth: "header:xi-api-key"}, "exa.ai": {host: "api.exa.ai", auth: "x-api-key"}, "serper.dev": {host: "google.serper.dev", auth: "x-api-key"},
	"figma.com": {host: "api.figma.com", auth: "header:X-Figma-Token"}, "brevo.com": {host: "api.brevo.com", auth: "header:api-key"}, "pinecone.io": {host: "api.pinecone.io", auth: "header:api-key"},
	"postmarkapp.com": {host: "api.postmarkapp.com", auth: "header:X-Postmark-Server-Token"}, "search.brave.com": {host: "api.search.brave.com", auth: "header:X-Subscription-Token"}, "newsapi.org": {host: "newsapi.org", auth: "x-api-key"},
	"openai.azure.com": {auth: "header:api-key"}, "supabase.co": {auth: "header:apikey"}, "myshopify.com": {auth: "header:X-Shopify-Access-Token"},
	"linear.app": {host: "api.linear.app", auth: "authorization"}, "clickup.com": {host: "api.clickup.com", auth: "authorization"}, "monday.com": {host: "api.monday.com", auth: "authorization"}, "assemblyai.com": {host: "api.assemblyai.com", auth: "authorization"},
	"discord.com": {host: "discord.com", auth: "authorization:Bot"}, "deepgram.com": {host: "api.deepgram.com", auth: "authorization:Token"}, "fal.ai": {host: "fal.run", auth: "authorization:Key"},
	"openweathermap.org": {host: "api.openweathermap.org", auth: "query:appid"}, "alphavantage.co": {host: "www.alphavantage.co", auth: "query:apikey"},
	// Keys that come with a username. No host: the API is at the pasted address.
	"twilio.com": {host: "api.twilio.com", auth: "basic", user: "Account SID"}, "plivo.com": {host: "api.plivo.com", auth: "basic", user: "Auth ID"},
	"mailgun.com": {host: "api.mailgun.net", auth: "basic", user: "Username", username: "api"}, "mailjet.com": {host: "api.mailjet.com", auth: "basic", user: "API key (the secret key goes above)"},
	"razorpay.com": {host: "api.razorpay.com", auth: "basic", user: "Key ID"}, "cloudinary.com": {host: "api.cloudinary.com", auth: "basic", user: "API key (the API secret goes above)"},
	"browserstack.com": {host: "api.browserstack.com", auth: "basic", user: "BrowserStack username"}, "bitbucket.org": {host: "api.bitbucket.org", auth: "basic", user: "Email address"},
	"atlassian.net": {auth: "basic", user: "Email address"}, "zendesk.com": {auth: "basic", user: "Email address, then /token"},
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
			if k.host != "" {
				g.APIHost = k.host
			}
			if k.auth != "" {
				g.Auth = k.auth
			}
			g.User, g.Username = k.user, k.username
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
	Username string `json:"u"` // or an email address: before Email existed there was one box for both
	Email    string `json:"e,omitempty"`
	Password string `json:"p"`
	// Also are further addresses where the user allowed this login to be typed.
	Also []string `json:"also,omitempty"`
}

// LoginInput is what the user types for a website login. Email and Username
// are both optional; a site is given the one it asks for.
type LoginInput struct{ Email, Username, Password string }

func (l loginSecret) check() error {
	if n := len(l.Password); n < 4 || n > 1024 || len(l.Username) > 320 || len(l.Email) > 320 || !utf8.ValidString(l.Password) || !utf8.ValidString(l.Username) || !utf8.ValidString(l.Email) || strings.ContainsAny(l.Username+l.Email+l.Password, "\r\n\x00") {
		return ErrBadLogin
	}
	if l.Email != "" && !strings.Contains(l.Email, "@") {
		return ErrBadEmail
	}
	return nil
}

// rename puts in a new email address, username or both. An email address in the
// username box counts as the email address, also in what is already saved: older
// logins have one box for both.
func (l *loginSecret) rename(email, username string) {
	if email == "" && strings.Contains(username, "@") {
		email, username = username, ""
	}
	if (email != "" || username != "") && l.Email == "" && strings.Contains(l.Username, "@") {
		l.Email, l.Username = l.Username, ""
	}
	if email != "" {
		l.Email = email
	}
	if username != "" {
		l.Username = username
	}
}

func (l loginSecret) register() {
	_ = redaction.RegisterSecretBytes([]byte(l.Password))
}

// AddLogin saves a website login.
func (s *Service) AddLogin(ctx context.Context, name, link string, in LoginInput) (KeyInfo, error) {
	if !nameRE.MatchString(name) {
		return KeyInfo{}, ErrBadName
	}
	u, err := cleanLink(link)
	if err != nil {
		return KeyInfo{}, err
	}
	l := loginSecret{URL: u.String(), Username: strings.TrimSpace(in.Username), Email: strings.TrimSpace(in.Email), Password: in.Password}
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

const maxAlso = 8

// addAddress saves one more address with a login, after the user said so.
func (s *Service) addAddress(ctx context.Context, m moveAsk) error {
	k, found, err := s.loadKey(ctx, m.item)
	if err != nil {
		return ErrInternal
	}
	if !found {
		return ErrKeyNotFound
	}
	return s.rewriteSecret(ctx, k.Name, k.UpstreamHost, "", false, func(k keyRow, old []byte) ([]byte, error) {
		if k.AuthStyle != authLogin {
			return nil, ErrIsAPI
		}
		var l loginSecret
		if json.Unmarshal(old, &l) != nil {
			return nil, ErrInternal
		}
		if !slices.Contains(l.Also, m.to) {
			l.Also = append(l.Also, m.to)
		}
		l.Also = l.Also[max(0, len(l.Also)-maxAlso):]
		return json.Marshal(l)
	})
}

// EditLogin replaces what is not empty and keeps the rest.
func (s *Service) EditLogin(ctx context.Context, name, shownHost string, in LoginInput) error {
	in.Username, in.Email = strings.TrimSpace(in.Username), strings.TrimSpace(in.Email)
	if in == (LoginInput{}) {
		return ErrNoChange
	}
	return s.replaceSecret(ctx, name, shownHost, func(k keyRow, old []byte) ([]byte, error) {
		if k.AuthStyle != authLogin {
			return nil, ErrIsAPI
		}
		var l loginSecret
		if json.Unmarshal(old, &l) != nil {
			return nil, ErrInternal
		}
		l.rename(in.Email, in.Username)
		if in.Password != "" {
			l.Password = in.Password
		}
		if err := l.check(); err != nil {
			return nil, err
		}
		l.register()
		return json.Marshal(l)
	})
}
