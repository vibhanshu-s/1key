package onekey

import (
	"context"
	"errors"
	"testing"
)

// A username given on its own is combined into basic auth; the old one-field
// "user:key" way still works; and a bare token with no username is refused.
func TestAPIKeyUsernameCombined(t *testing.T) {
	s, _ := newTestService(t)
	ctx := context.Background()
	if _, err := s.AddKey(ctx, AddKeyRequest{Name: "kag", Provider: "custom", Host: "www.kaggle.com", Auth: "basic", Username: "alice", Secret: []byte("kagglekey123")}); err != nil {
		t.Fatalf("username + token: %v", err)
	}
	if got := savedSecret(t, s, "kag"); got != "alice:kagglekey123" {
		t.Fatalf("stored %q", got)
	}
	if _, err := s.AddKey(ctx, AddKeyRequest{Name: "kag2", Provider: "custom", Host: "www.kaggle.com", Auth: "basic", Secret: []byte("bob:anotherkey9")}); err != nil {
		t.Fatalf("user:key form: %v", err)
	}
	if got := savedSecret(t, s, "kag2"); got != "bob:anotherkey9" {
		t.Fatalf("stored %q", got)
	}
	if _, err := s.AddKey(ctx, AddKeyRequest{Name: "kag3", Provider: "custom", Host: "www.kaggle.com", Auth: "basic", Secret: []byte("justatoken123")}); !errors.Is(err, ErrBasicNeedsUser) {
		t.Fatalf("no username anywhere: %v", err)
	}
	// A username with a colon or newline is not allowed to forge the pair.
	if _, err := s.AddKey(ctx, AddKeyRequest{Name: "kag4", Provider: "custom", Host: "www.kaggle.com", Auth: "basic", Username: "a:b", Secret: []byte("tokentoken12")}); !errors.Is(err, ErrBasicNeedsUser) {
		t.Fatalf("colon in username: %v", err)
	}
	// A username with control characters or spaces is rejected.
	if _, err := s.AddKey(ctx, AddKeyRequest{Name: "kag5", Provider: "custom", Host: "www.kaggle.com", Auth: "basic", Username: "ali\x01ce", Secret: []byte("tokentoken12")}); !errors.Is(err, ErrKeyBadChars) {
		t.Fatalf("control char in username: %v", err)
	}
	if _, err := s.AddKey(ctx, AddKeyRequest{Name: "kag6", Provider: "custom", Host: "www.kaggle.com", Auth: "basic", Username: "alice bob", Secret: []byte("tokentoken12")}); !errors.Is(err, ErrKeyBadChars) {
		t.Fatalf("space in username: %v", err)
	}
	// Combined username + token must stay within maxSecretLen.
	longUser := make([]byte, maxSecretLen)
	for i := range longUser {
		longUser[i] = 'a'
	}
	if _, err := s.AddKey(ctx, AddKeyRequest{Name: "kag7", Provider: "custom", Host: "www.kaggle.com", Auth: "basic", Username: string(longUser), Secret: []byte("tokentoken12")}); !errors.Is(err, ErrKeyTooLong) {
		t.Fatalf("oversized combined credential: %v", err)
	}
	// Pasting a 1Key placeholder as the token with a username still gets the placeholder error.
	if _, err := s.AddKey(ctx, AddKeyRequest{Name: "kag8", Provider: "custom", Host: "www.kaggle.com", Auth: "basic", Username: "alice", Secret: []byte("1k_placeholdervalue123")}); err == nil || errors.Is(err, ErrBasicNeedsUser) {
		t.Fatalf("placeholder with username: got %v, want placeholder error", err)
	}
	// Pasting user:1k_... directly also gets the placeholder error.
	if _, err := s.AddKey(ctx, AddKeyRequest{Name: "kag9", Provider: "custom", Host: "www.kaggle.com", Auth: "basic", Secret: []byte("alice:1k_placeholdervalue123")}); err == nil || errors.Is(err, ErrBasicNeedsUser) {
		t.Fatalf("user:placeholder: got %v, want placeholder error", err)
	}
}
