// Package keyprovider keeps the key-encryption key (KEK) of the vault. The KEK is
// random and saved in keys/, encrypted with a key made from the passphrase with
// Argon2id. Callers can encrypt and decrypt with it but never read it.
package keyprovider
