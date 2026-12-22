// Package vault encrypts what the user saves. Every secret has a key of its own
// (DEK), used once with AES-256-GCM; the DEK is encrypted by the KEK, which only
// the keyprovider package holds. Both encryptions are bound to the entry, its
// version and its provider, so that nothing can be swapped within the database.
//
// A secret is handed out only inside a callback and wiped after it. Every use and
// every change writes its audit row in the same transaction.
//
// docs/VAULT.md has the format.
package vault
