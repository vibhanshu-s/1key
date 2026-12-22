package onekey

// Sealed control channel. The local CLI finds the running 1Key through
// run.json, which another program of the same user could replace. So before
// the CLI sends a key or a passphrase, both sides must hold the channel key:
// a random key stored only encrypted under the vault's passphrase-protected
// key. A program that cannot open the vault can neither read a sealed
// request nor fake an answer. Each request uses a one-time challenge, so a
// captured one cannot be replayed, and each reply is tied to its request.
// Every call also has a fresh key of its own (forward.go).
//
// The dashboard uses the same format with a key made for one load of the page.

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"1api.local/core/internal/keyprovider"
	"1api.local/core/internal/redaction"
)

const (
	channelFile    = "channel.json"
	channelAAD     = "1key-control-channel-v1"
	challengeLife  = time.Minute
	maxChallenges  = 512
	reqSealLabel   = "1key-request|"
	replySealLabel = "1key-reply|"
)

var (
	// ErrNotGenuine: whatever answers is not the 1Key that owns this vault.
	ErrNotGenuine     = errors.New("the program answering as 1Key could not prove it is yours, so nothing secret was sent to it. Stop `1key run`, start it again and retry; if this keeps happening, another program may be imitating 1Key")
	errNeedSealed     = errors.New("this action needs your passphrase; use an up-to-date 1key command or the dashboard")
	errChannelDamaged = errors.New("1Key's channel file is missing or damaged. Stop `1key run` and start it again")
)

type channelItem struct {
	KEKVersion uint32 `json:"kek_version"`
	Nonce      []byte `json:"nonce"`
	Wrapped    []byte `json:"wrapped"`
}

// loadChannelKey opens dir's channel key with an unlocked provider. When
// create is set, a missing or unreadable one is replaced.
func loadChannelKey(ctx context.Context, kp keyprovider.KEKProvider, dir string, kekVersion uint32, create bool) ([]byte, error) {
	path := filepath.Join(dir, channelFile)
	if b, err := os.ReadFile(path); err == nil {
		var it channelItem
		if json.Unmarshal(b, &it) == nil && it.KEKVersion == kekVersion && len(it.Nonce) == keyprovider.NonceSize {
			w := keyprovider.WrappedKey{AlgorithmID: keyprovider.AlgorithmAES256GCM, Nonce: [keyprovider.NonceSize]byte(it.Nonce), Ciphertext: it.Wrapped}
			if k, err := kp.UnwrapDEK(ctx, kekVersion, w, []byte(channelAAD)); err == nil {
				return k, nil
			}
		}
	}
	if !create {
		return nil, errChannelDamaged
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	w, err := kp.WrapDEK(ctx, kekVersion, k, []byte(channelAAD))
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(channelItem{KEKVersion: kekVersion, Nonce: w.Nonce[:], Wrapped: w.Ciphertext})
	if err != nil {
		return nil, err
	}
	if err := writeFileAtomic(path, b, 0o600); err != nil {
		return nil, err
	}
	return k, nil
}

func channelAEAD(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func seal(key []byte, aad string, plain []byte) ([]byte, error) {
	a, err := channelAEAD(key)
	if err != nil {
		return nil, err
	}
	n := make([]byte, a.NonceSize())
	if _, err := rand.Read(n); err != nil {
		return nil, err
	}
	return a.Seal(n, n, plain, []byte(aad)), nil
}

func unseal(key []byte, aad string, data []byte) ([]byte, error) {
	a, err := channelAEAD(key)
	if err != nil || len(data) < a.NonceSize() {
		return nil, ErrNotGenuine
	}
	p, err := a.Open(nil, data[:a.NonceSize()], data[a.NonceSize():], []byte(aad))
	if err != nil {
		return nil, ErrNotGenuine
	}
	return p, nil
}

// replyLabel ties a reply to the exact sealed request it answers. Every
// request has a fresh random nonce, so an old reply never fits a new one.
func replyLabel(challenge string, request []byte) string {
	h := sha256.Sum256(request)
	return replySealLabel + challenge + "|" + hex.EncodeToString(h[:])
}

type challengeReply struct {
	Challenge string `json:"challenge"`
	Hello     []byte `json:"hello,omitempty"` // command line only: forward.go
}

type sealedEnvelope struct {
	Challenge string `json:"challenge"`
	Part      []byte `json:"part,omitempty"` // command line only
	Data      []byte `json:"data"`
}

type sealedRequest struct {
	Method string          `json:"method"`
	Path   string          `json:"path"`
	Body   json.RawMessage `json:"body,omitempty"`
}

type sealedReply struct {
	Status int             `json:"status"`
	Body   json.RawMessage `json:"body"`
}

// Authenticate opens the local vault's channel key with the passphrase.
// Nothing is sent. Afterwards every request of this client is sealed.
func (c *Client) Authenticate(ctx context.Context, dir string, pass []byte) error {
	b, err := os.ReadFile(filepath.Join(dir, channelFile))
	var it channelItem
	if err != nil || json.Unmarshal(b, &it) != nil || it.KEKVersion == 0 {
		return errChannelDamaged
	}
	kp, err := keyprovider.NewPassphraseProvider(keyprovider.ProviderOptions{Kind: keyprovider.KindPassphrase, DataDir: dir, UnlockMaterial: pass})
	if err != nil {
		return ErrWrongPassphrase
	}
	defer kp.Close()
	if _, err := kp.Unlock(ctx, it.KEKVersion); err != nil {
		return ErrWrongPassphrase
	}
	c.key, err = loadChannelKey(ctx, kp, dir, it.KEKVersion, false)
	return err
}

// needsSealing lists the calls that carry a key or passphrase, or return a
// dashboard login link.
func needsSealing(method, path string) bool {
	if method != http.MethodPost {
		return false
	}
	// use and runs hand out virtual keys: without this, any program that can
	// read run.json could use your keys.
	return path == "keys" || path == "logins" || path == "unlock" || path == "import" || path == "dashboard-link" || path == "use" || path == "runs" ||
		strings.HasPrefix(path, "logins/") ||
		strings.HasPrefix(path, "keys/") && (strings.HasSuffix(path, "/rotate") || strings.HasSuffix(path, "/remove"))
}

func (c *Client) doSealed(ctx context.Context, method, path string, in, out any) error {
	var ch challengeReply
	if err := c.send(ctx, http.MethodPost, "challenge", nil, &ch); err != nil {
		return err
	}
	part, keys, err := answerHello(c.key, ch.Challenge, ch.Hello)
	if err != nil {
		return err // whatever answered cannot open this vault: it gets nothing
	}
	defer keys.wipe()
	req := sealedRequest{Method: method, Path: path}
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		req.Body = b
	}
	plain, err := json.Marshal(req)
	if err != nil {
		return err
	}
	data, err := seal(keys.request, reqSealLabel+ch.Challenge, plain)
	redaction.Wipe(plain)
	redaction.Wipe(req.Body)
	if err != nil {
		return err
	}
	var env sealedEnvelope
	if err := c.send(ctx, http.MethodPost, "sealed", sealedEnvelope{Challenge: ch.Challenge, Part: part, Data: data}, &env); err != nil {
		return ErrNotGenuine
	}
	b, err := unseal(keys.reply, replyLabel(ch.Challenge, data), env.Data)
	if err != nil {
		return err
	}
	var r sealedReply
	if err := json.Unmarshal(b, &r); err != nil {
		return ErrNotGenuine
	}
	return decodeReply(r.Status, r.Body, out)
}

// ---- server side ----

type challenge struct {
	until time.Time
	key   hpke.PrivateKey // for a call of the command line; nil for one of a page
}

// newChallenge starts a sealed call. With the channel key it is one for the
// command line, and hello is 1Key's part of the agreement.
func (c *ControlServer) newChallenge(channel []byte) (id string, hello []byte, err error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	id = hex.EncodeToString(b)
	var ch challenge
	if len(channel) == 32 {
		if ch.key, hello, err = newHello(channel, id); err != nil {
			return "", nil, err
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for k, old := range c.challenges {
		if !now.Before(old.until) {
			delete(c.challenges, k)
		}
	}
	// Full: forget the oldest rather than refuse, so nobody can block the
	// owner by asking for challenges and not using them.
	for len(c.challenges) >= maxChallenges {
		oldest := ""
		for k, old := range c.challenges {
			if oldest == "" || old.until.Before(c.challenges[oldest].until) {
				oldest = k
			}
		}
		delete(c.challenges, oldest)
	}
	if c.challenges == nil {
		c.challenges = map[string]challenge{}
	}
	ch.until = now.Add(challengeLife)
	c.challenges[id] = ch
	return id, hello, nil
}

func (c *ControlServer) takeChallenge(id string) (challenge, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch, ok := c.challenges[id]
	delete(c.challenges, id)
	return ch, ok && c.now().Before(ch.until)
}

// replyBuffer collects a handler's answer so it can be sealed.
type replyBuffer struct {
	h      http.Header
	status int
	b      bytes.Buffer
}

func (r *replyBuffer) Header() http.Header { return r.h }
func (r *replyBuffer) WriteHeader(s int) {
	if r.status == 0 {
		r.status = s
	}
}
func (r *replyBuffer) Write(b []byte) (int, error) {
	r.WriteHeader(http.StatusOK)
	return r.b.Write(b)
}

// inner handles a call that did not arrive as plain HTTP.
func (c *ControlServer) inner(ctx context.Context, remote string, req sealedRequest, as apiCaller) ([]byte, error) {
	r, err := http.NewRequestWithContext(ctx, req.Method, "http://sealed.invalid/api/"+req.Path, bytes.NewReader(req.Body))
	if err != nil {
		return nil, err
	}
	r.RemoteAddr = remote
	r.Header.Set("Content-Type", "application/json")
	rec := &replyBuffer{h: http.Header{}}
	c.handleAPI(rec, r, strings.TrimPrefix(r.URL.Path, "/api/"), as)
	return json.Marshal(sealedReply{Status: rec.status, Body: json.RawMessage(rec.b.Bytes())})
}

func (c *ControlServer) handleSealed(w http.ResponseWriter, r *http.Request, key []byte, as apiCaller) {
	refuse := func() { apiError(w, http.StatusForbidden, "sealed request refused") }
	var env sealedEnvelope
	limit := int64(maxAPIBody)
	if s := c.service(); as == callerSealedDashboard && (s == nil || s.Locked()) {
		limit = 2 * maxBackupFile // a backup to restore, never while 1Key is open
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, limit))
	dec.DisallowUnknownFields()
	if dec.Decode(&env) != nil || len(key) != 32 {
		refuse()
		return
	}
	ch, ok := c.takeChallenge(env.Challenge)
	if !ok || (ch.key != nil) != (as == callerSealedCLI) {
		refuse()
		return
	}
	keys := callKeys{request: key, reply: key} // a page: its own, for this load
	if ch.key != nil {
		var err error
		if keys, err = takeAnswer(ch.key, key, env.Challenge, env.Part); err != nil {
			refuse()
			return
		}
		defer keys.wipe()
	}
	plain, err := unseal(keys.request, reqSealLabel+env.Challenge, env.Data)
	if err != nil {
		refuse()
		return
	}
	defer redaction.Wipe(plain)
	var req sealedRequest
	if json.Unmarshal(plain, &req) != nil {
		refuse()
		return
	}
	defer redaction.Wipe(req.Body)
	reply, err := c.inner(r.Context(), r.RemoteAddr, req, as)
	if err != nil {
		refuse()
		return
	}
	data, err := seal(keys.reply, replyLabel(env.Challenge, env.Data), reply)
	if err != nil {
		refuse()
		return
	}
	writeJSON(w, http.StatusOK, sealedEnvelope{Challenge: env.Challenge, Data: data})
}
