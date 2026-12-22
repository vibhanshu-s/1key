package gateway

// The ONLY outbound network path in 1Key (docs/EGRESS_INVENTORY.md row
// "Upstream provider (allow-listed per key)"). The egress source test pins
// outbound primitives to this file.
//
// Guarantees enforced here, independent of the caller:
//   - TLS only (minimum TLS 1.2, system roots unless a test pool is given);
//     the certificate must be valid for the grant's host;
//   - the dialer refuses any address other than <grant host>:443, so a
//     redirect, a crafted URL or an HTTP proxy env var cannot send the key
//     elsewhere (environment proxies are ignored: Proxy is nil);
//   - no automatic redirect following (RoundTrip, not Client.Do), no
//     transparent decompression (the scrubber must see plaintext bytes).

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"
)

type roundTripper interface {
	RoundTrip(*http.Request) (*http.Response, error)
}

var errDialRefused = errors.New("dial refused: not the allow-listed upstream")

type allowHostKey struct{}

// withAllowedHost binds the only host the dialer may reach for this request.
func withAllowedHost(ctx context.Context, host string) context.Context {
	return context.WithValue(ctx, allowHostKey{}, strings.ToLower(host)+":443")
}

func newUpstreamTransport(roots *x509.CertPool, dialOverride func(hostport string) (string, bool), headerTimeout time.Duration) roundTripper {
	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	return &http.Transport{
		Proxy: nil, // never honor HTTP(S)_PROXY: the key must go straight to the provider
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			want, _ := ctx.Value(allowHostKey{}).(string)
			if want == "" || !strings.EqualFold(addr, want) || (network != "tcp" && network != "tcp4" && network != "tcp6") {
				return nil, errDialRefused
			}
			if dialOverride != nil {
				if alt, ok := dialOverride(addr); ok {
					addr = alt
				}
			}
			return d.DialContext(ctx, network, addr)
		},
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		// HTTP/1.1 only: HTTP/2 HPACK tables would keep a copy of the auth
		// header on pooled connections after lock.
		ForceAttemptHTTP2:      false,
		TLSNextProto:           map[string]func(string, *tls.Conn) http.RoundTripper{},
		DisableCompression:     true,
		MaxIdleConns:           32,
		IdleConnTimeout:        90 * time.Second,
		TLSHandshakeTimeout:    15 * time.Second,
		ResponseHeaderTimeout:  headerTimeout,
		MaxResponseHeaderBytes: 1 << 20,
	}
}
