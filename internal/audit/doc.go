// Package audit keeps 1Key's activity log: an append-only table in which every
// row contains the hash of the row before it and an Ed25519 signature. Changing,
// removing or reordering a row is found by Verifier.
//
// A row is written in the same transaction as the change it describes (AppendTx),
// so nothing happens without a trace, and a log that cannot be written stops the
// change.
//
// The signing key is derived (HKDF-SHA-256) from a random root. The root is saved
// encrypted under the passphrase (Argon2id, AES-256-GCM) in keys/audit-root.v1.json,
// apart from the vault's key and from the database. Public keys in the database
// are only a copy: KeyCustodian trusts the ones it derives itself.
//
// 1Key writes no key rotation or root recovery. The checks for them stay, so that
// such a row, put there by someone else, is examined in full or refused.
//
// What the log cannot show: rows cut off at its end, and changes by a program that
// runs as the same user while 1Key is open. See docs/SECURITY.md.
package audit
