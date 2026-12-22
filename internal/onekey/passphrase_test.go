package onekey

import (
	"context"
	"errors"
	"os"
	"testing"
)

func TestEasyPassphrasesAreRefused(t *testing.T) {
	for _, p := range []string{
		"Passw0rd", "password", "PASSWORD1", "P@ssw0rd!", "p@$$w0rd", "pa55word", "Password2024!", "password19900512", "!!password!!",
		"pass word", "pass-word_1", "passwordpassword", "PassPass", "$unshine1", "Sunsh1ne", "we1come1", "We!come2024",
		"12345678", "87654321", "0123456789", "11111111", "12121212", "19900512", "9876501234", "1234 5678",
		"qwertyuiop", "qwerty123", "poiuytrewq", "asdfghjkl", "abcd1234", "abc123xyz", "aaaa1111", "1q2w3e4r", "1qaz2wsx", "qwertzuiop",
		"iloveyou", "ILoveYou2", "letmein1", "let me in", "trustno1", "Summer2024", "football12", "michael1987", "onekey123", "1KeyPassword",
		"correct horse battery staple", "abababab", "a1b2c3d4", "........", "a       ", "a--------------",
	} {
		if err := checkNewPassphrase([]byte(p)); !errors.Is(err, ErrCommonPassphrase) {
			t.Errorf("%q: %v", p, err)
		}
	}
	for _, p := range []string{
		"amber canoe whistle forty", "violet tractor lemon seven", testPass, "another-passphrase", // words may be common, their mix is not
		"kX7#pQ2v", "tr4ct0r-lemon", "password for my cat's tractor", "sunshine violet 7", "GrüneTanne€77", "ключ-от-дома-7",
		"83719264058", "horseradish", "summerhouse roof", "passwordless tractor",
	} {
		if err := checkNewPassphrase([]byte(p)); err != nil {
			t.Errorf("%q: %v", p, err)
		}
	}
	p := []byte("Violet Tractor-Seven")
	if _ = checkNewPassphrase(p); string(p) != "Violet Tractor-Seven" {
		t.Error("the caller's passphrase was changed")
	}
}

// Every way to choose a passphrase refuses an easy one and changes nothing.
func TestEasyPassphraseRefusedEverywhere(t *testing.T) {
	ctx, easy := context.Background(), []byte("Passw0rd")
	dir := t.TempDir()
	if err := Init(ctx, dir, easy); !errors.Is(err, ErrCommonPassphrase) || IsInitialized(dir) {
		t.Fatalf("init: %v", err)
	}
	if left, _ := os.ReadDir(dir); len(left) > 0 {
		t.Fatalf("a refused setup left %v", left)
	}
	s, _ := newTestService(t)
	if err := s.ChangePassphrase(ctx, []byte(testPass), easy); !errors.Is(err, ErrCommonPassphrase) {
		t.Fatalf("change: %v", err)
	}
	codes, err := s.NewCodes(ctx, []byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	s.Lock()
	if err := s.OpenWithCode(ctx, codes[0], easy); !errors.Is(err, ErrCommonPassphrase) || !s.Locked() {
		t.Fatalf("backup code: %v", err)
	}
	if err := s.Unlock(ctx, []byte(testPass)); err != nil {
		t.Fatalf("the passphrase changed: %v", err)
	}
}

// Whoever chose an easy passphrase before 1Key refused them can still open it,
// and change it.
func TestEarlierEasyPassphraseStillOpens(t *testing.T) {
	ctx, dir, easy := context.Background(), t.TempDir(), []byte("Passw0rd")
	if err := install(dir, Options{}, func(tmp string) error { return create(ctx, tmp, easy) }); err != nil {
		t.Fatal(err)
	}
	s, err := Open(ctx, dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Unlock(ctx, easy); err != nil {
		t.Fatal(err)
	}
	if err := s.ChangePassphrase(ctx, easy, []byte(nextPass)); err != nil {
		t.Fatal(err)
	}
}
