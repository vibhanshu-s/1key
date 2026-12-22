package onekey

import (
	"net/netip"
	"strings"

	"1api.local/core/internal/gateway"
)

// ProviderSpec describes how a provider is reached and configured in a
// project's .env. Host is the ONLY host the real key is ever sent to.
type ProviderSpec struct {
	Provider string
	Host     string
	Auth     string
	// EnvKey / EnvBase are the environment variable names written to .env.
	EnvKey  string
	EnvBase string
	// BasePath is appended to the proxy route in the base URL so SDK defaults
	// line up (e.g. OpenAI SDKs expect the base URL to include /v1).
	BasePath string
}

var builtinSpecs = map[string]ProviderSpec{
	"openai":     {Provider: "openai", Host: "api.openai.com", Auth: gateway.AuthBearer, EnvKey: "OPENAI_API_KEY", EnvBase: "OPENAI_BASE_URL", BasePath: "/v1"},
	"anthropic":  {Provider: "anthropic", Host: "api.anthropic.com", Auth: gateway.AuthXAPIKey, EnvKey: "ANTHROPIC_API_KEY", EnvBase: "ANTHROPIC_BASE_URL"},
	"gemini":     {Provider: "gemini", Host: "generativelanguage.googleapis.com", Auth: gateway.AuthXGoogAPIKey, EnvKey: "GEMINI_API_KEY", EnvBase: "GOOGLE_GEMINI_BASE_URL"},
	"openrouter": {Provider: "openrouter", Host: "openrouter.ai", Auth: gateway.AuthBearer, EnvKey: "OPENROUTER_API_KEY", EnvBase: "OPENROUTER_BASE_URL", BasePath: "/api/v1"},
}

// Providers lists the supported provider ids.
func Providers() []string { return []string{"openai", "anthropic", "gemini", "openrouter", "custom"} }

func resolveSpec(provider, host, auth string) (ProviderSpec, error) {
	provider = strings.ToLower(strings.TrimSpace(provider))
	if spec, ok := builtinSpecs[provider]; ok {
		if host != "" && !strings.EqualFold(host, spec.Host) {
			return ProviderSpec{}, ErrBadHost
		}
		return spec, nil
	}
	if provider != "custom" {
		return ProviderSpec{}, ErrBadProvider
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if !hostRE.MatchString(host) || len(host) > 253 || isIPLiteral(host) {
		return ProviderSpec{}, ErrBadHost
	}
	if auth == "" {
		auth = gateway.AuthBearer
	}
	slot, err := gateway.ParseAuthStyle(auth)
	if err != nil {
		return ProviderSpec{}, ErrBadAuth
	}
	// Store the canonical form (e.g. header:X-Api-Token).
	if slot.Kind == "header" && auth != gateway.AuthXAPIKey && auth != gateway.AuthXGoogAPIKey {
		auth = "header:" + slot.Name
	}
	return ProviderSpec{Provider: "custom", Host: host, Auth: auth}, nil
}

// SpecForKey returns the env/base-path spec for a stored key.
func SpecForKey(k KeyInfo) ProviderSpec {
	if spec, ok := builtinSpecs[k.Provider]; ok {
		return spec
	}
	env := strings.ToUpper(strings.NewReplacer("-", "_").Replace(k.Name))
	return ProviderSpec{Provider: "custom", Host: k.UpstreamHost, Auth: k.AuthStyle, EnvKey: "ONEKEY_" + env + "_API_KEY", EnvBase: "ONEKEY_" + env + "_BASE_URL"}
}

// isIPLiteral rejects IP-address hosts: an allow-listed host must be a DNS
// name so TLS verification binds the key to a certificate for that name.
// Note: a DNS name that RESOLVES to a loopback/private address
// is not rejected; the key still only goes to a server presenting a valid
// public certificate for that exact name.
func isIPLiteral(host string) bool {
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	last := host[strings.LastIndex(host, ".")+1:]
	for _, c := range last {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
