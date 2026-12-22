package onekey

// Backup codes: a way in for someone who forgot the passphrase. Each code is
// 125 random bits and opens a sealed copy of the passphrase kept in
// recovery.json. Without a code that file says nothing. The codes themselves
// are shown once and never stored. Changing the passphrase ends all of them,
// and a code can only be used together with choosing a new passphrase, so no
// code works twice.

import (
	"context"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"1api.local/core/internal/redaction"
)

const (
	recoveryFile = "recovery.json"
	codeCount    = 6
	codeLen      = 25 // characters of 5 bits
	codeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	codeLabel    = "1key-backup-code-v1"
	codePad      = 256 // the sealed copy does not tell how long the passphrase is
)

// wrongCode counts as a wrong passphrase, so trying codes is slowed down too.
type wrongCode string

func (e wrongCode) Error() string   { return string(e) }
func (e wrongCode) Is(t error) bool { return t == ErrWrongPassphrase }

const (
	ErrWrongCode = wrongCode("that is not one of your current backup codes. Check it for typing mistakes")
	ErrOldCode   = wrongCode("this backup code is from before your passphrase was changed, so it no longer works")
)

type recoveryCodes struct {
	Version int          `json:"version"`
	Made    time.Time    `json:"made"`
	Codes   []sealedCode `json:"codes"`
}

type sealedCode struct {
	Salt []byte `json:"salt"`
	Box  []byte `json:"box"` // nonce and sealed passphrase
}

func newCode() (string, error) {
	b := make([]byte, codeLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	var out strings.Builder
	for i, c := range b {
		if i > 0 && i%5 == 0 {
			out.WriteByte('-')
		}
		out.WriteByte(codeAlphabet[c&31])
	}
	return out.String(), nil
}

// plainCode undoes what people do to a code when they type it.
func plainCode(s string) string {
	var out strings.Builder
	for _, c := range strings.ToUpper(s) {
		switch c {
		case 'O':
			c = '0'
		case 'I', 'L':
			c = '1'
		}
		if strings.ContainsRune(codeAlphabet, c) {
			out.WriteRune(c)
		}
	}
	return out.String()
}

func codeKey(code string, salt []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, []byte(plainCode(code)), salt, codeLabel, 32)
}

func sealCode(code string, pass []byte) (sealedCode, error) {
	c := sealedCode{Salt: make([]byte, 16)}
	if _, err := rand.Read(c.Salt); err != nil {
		return c, err
	}
	key, err := codeKey(code, c.Salt)
	if err != nil {
		return c, err
	}
	defer redaction.Wipe(key)
	aead, err := channelAEAD(key)
	if err != nil {
		return c, err
	}
	plain := make([]byte, (2+len(pass)+codePad-1)/codePad*codePad)
	defer redaction.Wipe(plain)
	binary.BigEndian.PutUint16(plain, uint16(len(pass)))
	copy(plain[2:], pass)
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return c, err
	}
	c.Box = aead.Seal(nonce, nonce, plain, []byte(codeLabel))
	return c, nil
}

func (c sealedCode) open(code string) ([]byte, bool) {
	key, err := codeKey(code, c.Salt)
	if err != nil {
		return nil, false
	}
	defer redaction.Wipe(key)
	aead, err := channelAEAD(key)
	if err != nil || len(c.Box) < aead.NonceSize() {
		return nil, false
	}
	n := aead.NonceSize()
	plain, err := aead.Open(nil, c.Box[:n], c.Box[n:], []byte(codeLabel))
	if err != nil || len(plain) < 2 {
		return nil, false
	}
	defer redaction.Wipe(plain)
	size := int(binary.BigEndian.Uint16(plain))
	if size > len(plain)-2 {
		return nil, false
	}
	return append([]byte(nil), plain[2:2+size]...), true
}

// NewCodes makes a new set of backup codes and ends the one before.
func (s *Service) NewCodes(ctx context.Context, pass []byte) ([]string, error) {
	if len(pass) > 1<<15 {
		return nil, ErrWrongPassphrase
	}
	if s.Locked() {
		return nil, ErrLocked
	}
	if err := s.VerifyPassphrase(ctx, pass); err != nil {
		return nil, err
	}
	r := recoveryCodes{Version: 1, Made: s.now().UTC()}
	var codes []string
	for range codeCount {
		code, err := newCode()
		if err != nil {
			return nil, ErrInternal
		}
		c, err := sealCode(code, pass)
		if err != nil {
			return nil, ErrInternal
		}
		codes, r.Codes = append(codes, code), append(r.Codes, c)
	}
	b, err := json.Marshal(r)
	if err != nil {
		return nil, ErrInternal
	}
	if err := writeDataFileAtomic(filepath.Join(s.dir, recoveryFile), b, 0o600); err != nil {
		return nil, errors.New("the backup codes could not be saved, so none were made")
	}
	s.AuditEvent(ctx, "onekey.codes_made", map[string]any{"count": codeCount})
	return codes, nil
}

func readCodes(dir string) (recoveryCodes, bool) {
	var r recoveryCodes
	b, err := os.ReadFile(filepath.Join(dir, recoveryFile))
	if err != nil || len(b) > 1<<20 || json.Unmarshal(b, &r) != nil || r.Version != 1 {
		return recoveryCodes{}, false
	}
	return r, true
}

// CodesMade tells when the current backup codes were made; zero: there are none.
func (s *Service) CodesMade() time.Time {
	r, _ := readCodes(s.dir)
	return r.Made
}

// OpenWithCode opens 1Key with a backup code and sets a new passphrase. If
// anything goes wrong, 1Key is locked afterwards and the code still works.
func (s *Service) OpenWithCode(ctx context.Context, code string, next []byte) error {
	if err := checkNewPassphrase(next); err != nil {
		return err
	}
	r, _ := readCodes(s.dir)
	var pass []byte
	if len(plainCode(code)) == codeLen {
		for _, c := range r.Codes {
			if p, ok := c.open(code); ok {
				pass = p
				break
			}
		}
	}
	if pass == nil {
		return ErrWrongCode
	}
	defer redaction.Wipe(pass)
	if s.Locked() {
		if err := s.Unlock(ctx, pass); err != nil {
			if errors.Is(err, ErrWrongPassphrase) {
				return ErrOldCode
			}
			return err
		}
	}
	if err := s.ChangePassphrase(ctx, pass, next); err != nil {
		s.Lock()
		if errors.Is(err, ErrWrongPassphrase) {
			return ErrOldCode
		}
		return err
	}
	s.AuditEvent(ctx, "onekey.code_used", map[string]any{})
	return nil
}
