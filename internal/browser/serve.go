package browser

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"time"
)

// AppPage answers everything the 1Key window asks for.
type AppPage interface {
	// Asset is a file of the page, by path.
	Asset(path string) (status int, header http.Header, body []byte)
	// Call answers a call the page's script makes; nil: it was not a valid one.
	Call(ctx context.Context, payload []byte) []byte
}

const (
	// BlankPage is what the window shows until Serve.
	BlankPage = "data:text/html,<title>1Key</title>"
	// appOrigin is an address that can never exist (RFC 2606). It is https, so
	// that the page counts as secure; nothing is ever sent there.
	appOrigin   = "https://1key.invalid"
	callBinding = "oneKeyCall" // page -> 1Key, a function in the page
	callReply   = "oneKeyReply"
	callTime    = 125 * time.Second
)

// Serve shows page in the window. Its files, calls and answers all travel over
// the pipe to this browser: no port is involved, and every request for any
// other address fails.
func (w *Window) Serve(ctx context.Context, page AppPage) error {
	live, stop := context.WithCancel(context.Background())
	go func() { <-w.closed; stop() }()
	w.b.onEvent(func(session, method string, params json.RawMessage) {
		if session != w.session {
			return
		}
		switch method { // each on its own: this must not hold up the reader
		case "Fetch.requestPaused":
			go w.answerRequest(live, page, params)
		case "Runtime.bindingCalled":
			go w.answerCall(live, page, params)
		}
	})
	for _, c := range []struct {
		method string
		params map[string]any
	}{
		{"Fetch.enable", map[string]any{"patterns": []map[string]any{{"urlPattern": "*"}}}},
		{"Runtime.enable", nil},
		{"Runtime.addBinding", map[string]any{"name": callBinding}},
		{"Page.navigate", map[string]any{"url": appOrigin + "/"}},
	} {
		if err := w.b.Call(ctx, w.session, c.method, c.params, nil); err != nil {
			return err
		}
	}
	return nil
}

func (w *Window) answerRequest(ctx context.Context, page AppPage, params json.RawMessage) {
	var p struct {
		RequestID string `json:"requestId"`
		Request   struct {
			URL    string `json:"url"`
			Method string `json:"method"`
		} `json:"request"`
	}
	if json.Unmarshal(params, &p) != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	u, err := url.Parse(p.Request.URL)
	if err != nil || u.Scheme+"://"+u.Host != appOrigin || p.Request.Method != http.MethodGet {
		_ = w.b.Call(ctx, w.session, "Fetch.failRequest", map[string]any{"requestId": p.RequestID, "errorReason": "BlockedByClient"}, nil)
		return
	}
	status, header, body := page.Asset(u.Path)
	hs := []map[string]string{}
	for k := range header {
		hs = append(hs, map[string]string{"name": k, "value": header.Get(k)})
	}
	_ = w.b.Call(ctx, w.session, "Fetch.fulfillRequest", map[string]any{"requestId": p.RequestID, "responseCode": status,
		"responseHeaders": hs, "body": base64.StdEncoding.EncodeToString(body)}, nil)
}

func (w *Window) answerCall(ctx context.Context, page AppPage, params json.RawMessage) {
	defer clear(params) // it can hold a passphrase
	var p struct {
		Name    string `json:"name"`
		Payload string `json:"payload"`
		Context int64  `json:"executionContextId"`
	}
	if json.Unmarshal(params, &p) != nil || p.Name != callBinding {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, callTime)
	defer cancel()
	in := []byte(p.Payload)
	defer clear(in)
	out := page.Call(ctx, in)
	if out == nil {
		return
	}
	// The answer is an argument, never part of the script.
	_ = w.b.Call(ctx, w.session, "Runtime.callFunctionOn", map[string]any{"executionContextId": p.Context,
		"functionDeclaration": "function(r){window." + callReply + "&&window." + callReply + "(r)}", "arguments": []map[string]any{{"value": string(out)}}}, nil)
	clear(out)
}
