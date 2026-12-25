package onekey

// Local-only network helpers (docs/EGRESS_INVENTORY.md; pinned by the egress
// source test). Nothing here contacts another machine:
//   - Client talks to the running `1key run` control API on 127.0.0.1 only;
//   - dialSocket opens a socket file on Linux, which no network reaches;
//   - ReachableFromNetwork dials THIS machine's own non-loopback interface
//     addresses to prove the proxy/dashboard are NOT exposed to the network.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"
)

// ErrPortTaken: something already listens there.
var ErrPortTaken = errors.New("no port could be opened on this computer; a security program may prevent it")

// ErrUnreachable: nothing answers at the address in run.json.
var ErrUnreachable = errors.New("could not reach the running 1Key; is it still open?")

// Client is the CLI's control client for a running 1Key process.
type Client struct {
	base  string
	token string
	key   []byte // channel key after Authenticate (channel.go)
	hc    *http.Client
}

// NewClient returns a client for ri, refusing any non-loopback address.
func NewClient(ri RunInfo) (*Client, error) {
	host, _, err := net.SplitHostPort(ri.ControlAddr)
	if err != nil {
		return nil, errors.New("run.json is malformed; stop 1Key and start it again with: 1key run")
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, errors.New("run.json points at a non-loopback address; refusing to talk to it")
	}
	d := &net.Dialer{Timeout: 3 * time.Second}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != ri.ControlAddr {
				return nil, errors.New("refused: not the local 1Key control address")
			}
			if ri.ControlSocket != "" {
				return dialPrivate(ctx, ri.ControlSocket)
			}
			return d.DialContext(ctx, network, addr)
		},
	}
	return &Client{
		base:  "http://" + ri.ControlAddr,
		token: ri.ControlToken,
		hc: &http.Client{Transport: tr, Timeout: 120 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
	}, nil
}

// dialSocket connects to a socket file of this computer.
func dialSocket(ctx context.Context, path string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "unix", path)
}

// Do calls the control API. in (may be nil) is JSON-encoded; out (may be nil)
// receives the JSON response. API errors come back as their message.
//
// After Authenticate every call is sealed. A call that carries a secret is
// never sent any other way.
func (c *Client) Do(ctx context.Context, method, path string, in, out any) error {
	if c.key != nil {
		return c.doSealed(ctx, method, path, in, out)
	}
	if needsSealing(method, path) {
		return errNeedSealed
	}
	return c.send(ctx, method, path, in, out)
}

func (c *Client) send(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+"/api/"+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return ErrUnreachable
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return decodeReply(resp.StatusCode, b, out)
}

func decodeReply(status int, b []byte, out any) error {
	if status >= 400 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(b, &e) == nil && e.Error != "" {
			return errors.New(e.Error)
		}
		return errors.New("1Key returned HTTP " + strconv.Itoa(status))
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

// Ping reports whether the control API answers.
func (c *Client) Ping(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return c.send(ctx, http.MethodPost, "challenge", nil, nil) == nil
}

// ReachableFromNetwork tries to connect to port on each of this machine's
// own non-loopback interface addresses. Any successful connection means the
// port is exposed beyond loopback; it returns those addresses.
func ReachableFromNetwork(port int) ([]string, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, errors.New("could not list network interfaces")
	}
	d := &net.Dialer{Timeout: 400 * time.Millisecond}
	var exposed []string
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok || ipn.IP.IsLoopback() || ipn.IP.IsLinkLocalUnicast() || ipn.IP.IsMulticast() {
			continue
		}
		target := net.JoinHostPort(ipn.IP.String(), strconv.Itoa(port))
		conn, err := d.Dial("tcp", target)
		if err == nil {
			_ = conn.Close()
			exposed = append(exposed, target)
		}
	}
	return exposed, nil
}

// ListenNear listens on 127.0.0.1:port. If another program or Windows itself
// has that port, it takes the next free one: the same one every time, as long
// as the others are taken.
func ListenNear(port int) (net.Listener, int, error) {
	for _, p := range []int{port, port + 1, port + 2, port + 3, port + 4, port + 5, 0} {
		ln, err := ListenLoopback("127.0.0.1:" + strconv.Itoa(p))
		if err == nil {
			return ln, ln.Addr().(*net.TCPAddr).Port, nil
		}
	}
	return nil, 0, ErrPortTaken
}

// ListenLoopback listens on 127.0.0.1:port (port 0 = random). It refuses any
// other host: 1Key never binds a network-reachable socket.
func ListenLoopback(addr string) (net.Listener, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, errors.New("listen address must be host:port")
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, errors.New("1Key only listens on loopback (127.0.0.1 or ::1); refusing " + host)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("could not listen on %s: %w", addr, ErrPortTaken)
	}
	return ln, nil
}
