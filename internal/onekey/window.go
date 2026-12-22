package onekey

// The app's own window. Its page and all its calls travel over the private
// pipe to the window's browser (internal/browser), not over HTTP: there is no
// port, link or cookie that another program could try to use. Who may do what
// is decided by the same handlers as for the dashboard.

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"1api.local/core/internal/redaction"
)

// AppWindow is one opening of the 1Key window.
type AppWindow struct {
	c   *ControlServer
	sid string
	// What protects this window, for Settings: Windows leaves it out of
	// screenshots, and only Microsoft-signed code runs in its browser.
	NoPictures, OnlySigned bool
}

func (w *AppWindow) traits() string {
	out := "own"
	if w.NoPictures {
		out += " no-pictures"
	}
	if w.OnlySigned {
		out += " only-signed"
	}
	return out
}

// OpenWindow starts a session for the app's window. If 1Key is open, so is the
// window: the passphrase was entered since 1Key started. Close it with the window.
func (c *ControlServer) OpenWindow() *AppWindow {
	opened := c.openCount()
	w := &AppWindow{c: c, sid: RandomToken()}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sessions[w.sid] = session{window: true, opened: opened, expires: c.now().AddDate(100, 0, 0)}
	return w
}

// Close ends the session. Its page can do nothing any more.
func (w *AppWindow) Close() {
	w.c.mu.Lock()
	defer w.c.mu.Unlock()
	delete(w.c.sessions, w.sid)
}

// Asset is one of the page's own files. Every load of the page gets a token of
// its own, as on the dashboard.
func (w *AppWindow) Asset(path string) (status int, header http.Header, body []byte) {
	header = http.Header{}
	secHeaders(header)
	rel := strings.TrimPrefix(path, "/")
	name, ctype := assetFile(rel)
	b, err := uiFS.ReadFile(name)
	if err != nil || name == "ui/index.html" && rel != "" {
		return http.StatusNotFound, header, nil
	}
	if name == "ui/index.html" {
		pk := pageKeys{csrf: RandomToken()}
		if !w.c.addPageTo(w.sid, pk) {
			return http.StatusForbidden, header, nil
		}
		b = []byte(strings.NewReplacer("{{CSRF}}", pk.csrf, "{{SEAL}}", "", "{{WINDOW}}", w.traits()).Replace(string(b)))
	}
	header.Set("Content-Type", ctype)
	return http.StatusOK, header, b
}

type windowCall struct {
	ID    int64  `json:"id"`
	Token string `json:"token"`
	sealedRequest
}

type windowReply struct {
	ID    int64           `json:"id"`
	Reply json.RawMessage `json:"reply"`
}

// Call answers one call of the page, or nil if it is not one.
func (w *AppWindow) Call(ctx context.Context, payload []byte) []byte {
	limit := maxAPIBody
	if s := w.c.service(); s == nil || s.Locked() {
		limit = 2 * maxBackupFile // a backup to restore, never while 1Key is open
	}
	var q windowCall
	if len(payload) > limit || json.Unmarshal(payload, &q) != nil || !w.has(q.Token) {
		return nil
	}
	defer redaction.Wipe(q.Body)
	ctx = context.WithValue(ctx, pageRefKey{}, pageRef{w.sid, q.Token})
	reply, err := w.c.inner(ctx, "", q.sealedRequest, callerSealedDashboard)
	if err != nil {
		return nil
	}
	out, _ := json.Marshal(windowReply{ID: q.ID, Reply: reply})
	return out
}

func (w *AppWindow) has(token string) bool {
	w.c.mu.Lock()
	defer w.c.mu.Unlock()
	for _, p := range w.c.sessions[w.sid].pages {
		if token != "" && p.csrf == token {
			return true
		}
	}
	return false
}
