package onekey

// The connection for updates (docs/EGRESS_INVENTORY.md): one file from 1Key's
// own website, never more. It is made only when the user asks for it or has
// turned the daily check on. Nothing about the user or this 1Key is sent, not
// even its version. What comes back is worth nothing without the maker's
// signature (update.go).

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"time"
)

// UpdateHost is the only host updates come from.
const UpdateHost = "1key-app.vercel.app"

var errUpdateNet = errors.New("1Key's website could not be reached. Check the internet connection and try again later")

// fetchUpdate returns downloads/<name>, of at most limit bytes. roots and dial
// are for tests.
func fetchUpdate(ctx context.Context, name string, limit int64, roots *x509.CertPool, dial func(string) string) ([]byte, error) {
	d := &net.Dialer{Timeout: 15 * time.Second}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != UpdateHost+":443" {
				return nil, errUpdateNet
			}
			if dial != nil {
				addr = dial(addr)
			}
			return d.DialContext(ctx, network, addr)
		},
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}, TLSHandshakeTimeout: 15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second, DisableKeepAlives: true, DisableCompression: true,
	}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+UpdateHost+"/downloads/"+name, nil)
	if err != nil {
		return nil, errUpdateNet
	}
	req.Header.Set("User-Agent", "1Key")
	res, err := tr.RoundTrip(req) // never follows a redirect
	if err != nil {
		return nil, errUpdateNet
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, errUpdateNet
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, errUpdateNet
	}
	if int64(len(b)) > limit {
		return nil, errUpdateBad
	}
	return b, nil
}
