package onekey

// A fresh key for every call of the command line. The channel key alone would
// do to keep others out, but it never changes: whoever recorded calls and got
// the passphrase later could read them all. So 1Key and the command agree on a
// one-time key for each call and mix the channel key into it:
//
//	1Key    -> command: challenge, and a one-time public key sealed with the channel key
//	command -> 1Key:    its part of the agreement, and the sealed request
//	1Key    -> command: the sealed answer
//
// The agreement is X25519 with ML-KEM-768 (crypto/hpke): reading a recorded
// call takes breaking both, and the private halves are gone after the call.
// The command sends nothing until 1Key has proved that it is genuine.

import (
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/sha256"

	"1api.local/core/internal/redaction"
)

const helloLabel = "1key-hello-v2|"

func callKEM() hpke.KEM { return hpke.MLKEM768X25519() }

type callKeys struct{ request, reply []byte }

func (k callKeys) wipe() { redaction.Wipe(k.request); redaction.Wipe(k.reply) }

// newHello makes 1Key's one-time key for a challenge.
func newHello(channel []byte, challenge string) (hpke.PrivateKey, []byte, error) {
	k, err := callKEM().GenerateKey()
	if err != nil {
		return nil, nil, err
	}
	hello, err := seal(channel, helloLabel+challenge, k.PublicKey().Bytes())
	return k, hello, err
}

// answerHello is the command's side: its part, and the keys of this call.
func answerHello(channel []byte, challenge string, hello []byte) (part []byte, keys callKeys, err error) {
	pub, err := unseal(channel, helloLabel+challenge, hello)
	if err != nil {
		return nil, keys, err
	}
	pk, err := callKEM().NewPublicKey(pub)
	if err != nil {
		return nil, keys, ErrNotGenuine
	}
	part, s, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(helloLabel+challenge))
	if err != nil {
		return nil, keys, err
	}
	keys, err = mixKeys(s, channel, challenge, pub, part)
	return part, keys, err
}

// takeAnswer is 1Key's side.
func takeAnswer(k hpke.PrivateKey, channel []byte, challenge string, part []byte) (keys callKeys, err error) {
	r, err := hpke.NewRecipient(part, k, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(helloLabel+challenge))
	if err != nil {
		return keys, err
	}
	return mixKeys(r, channel, challenge, k.PublicKey().Bytes(), part)
}

// mixKeys needs the one-time secret and the channel key, and ties the result
// to everything both sides have said.
func mixKeys(s interface {
	Export(string, int) ([]byte, error)
}, channel []byte, challenge string, pub, part []byte) (keys callKeys, err error) {
	once, err := s.Export("1key-call", 32)
	if err != nil {
		return keys, err
	}
	defer redaction.Wipe(once)
	h := sha256.New()
	h.Write([]byte(challenge)) // of one length, like pub
	h.Write(pub)
	h.Write(part)
	said := string(h.Sum(nil))
	if keys.request, err = hkdf.Key(sha256.New, once, channel, "1key-call-request|"+said, 32); err != nil {
		return keys, err
	}
	keys.reply, err = hkdf.Key(sha256.New, once, channel, "1key-call-reply|"+said, 32)
	return keys, err
}
