# How keys and logins are encrypted

`internal/vault` and `internal/keyprovider`. Existing data depends on every
detail here; do not change one without a new format version.

```
passphrase --Argon2id--> wrapping key --> KEK --> DEK --> key or login
                         (never stored)   keys\   1key.db  1key.db
```

* **DEK**: 32 random bytes for each version of each item. It encrypts the item
  with AES-256-GCM and a random 96-bit nonce.
* **KEK**: 32 random bytes per 1Key. It encrypts the DEKs, and is itself
  encrypted in `keys\vault-kek-v1.json` under the passphrase.
* **Passphrase**: Argon2id with 64 MiB, 3 passes, 4 lanes. Weaker or absurdly
  strong settings in the file are refused before any memory is taken.

Changing the passphrase rewrites only the wrapped KEK. The activity log's signing
key is wrapped in the same way (`internal/audit`).

## What each encryption is bound to

The additional data is a list of parts, each with its length in front as a 64-bit
big-endian number, so that no two lists look alike (`internal/vault/aad.go`).

| Label | Bound to |
|---|---|
| `1API-vault-secret-v1` | Item, provider, its name, address and auth style (as a SHA-256), version, algorithm |
| `1API-vault-dek-wrap-v1` | Item, provider, version, KEK version, algorithm |

So a row that is moved, swapped or edited does not decrypt. The labels say "1API"
for historic reasons and must stay.

## Using a key

`DecryptForUse` runs in one write transaction together with the signed log entry:
no entry, no key. The result is a `CredentialUse` that can be used once, wipes its
buffer afterwards, and prints as `[REDACTED:CredentialUse]`.

## States

`pending` → `active` → `retired` (replaced) or `revoked_local`. Only one version
of an item is active. 1Key overwrites the ciphertext and wrapped DEK when an item
is replaced, expired or removed.

## Limits

A key exists in memory as plain text while a request is sent, and Go may keep
copies. While 1Key is unlocked the KEK is in memory. See docs/SECURITY.md,
weaknesses 1 and 2.
