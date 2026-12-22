// Package store opens and creates 1Key's SQLite database and is the only package
// that knows about files, locks and schema versions.
//
// Rules that hold everywhere:
//   - One process at a time (a lock file), one writing connection, WAL mode,
//     synchronous=FULL.
//   - Init creates; Open never does. A store that is missing, damaged, on a network
//     drive, readable by others or of another version is refused, not repaired.
//   - The schema is compared text by text with the one in this package, so added
//     triggers, views or changed columns are found.
//   - With Config.RecoverCrash, a store whose program was killed opens with
//     everything that was committed; only an unfinished last write is cut off.
//   - After a normal close a SHA-256 of the database is saved next to it and
//     checked at the next Open. It finds damage, not tampering.
//
// Migrate has no caller in 1Key today, since there is one schema version in use.
// It stays because its tests cover the checks Open and audit.Migrate share, and
// the next schema change needs it.
//
// docs/STORE.md has the details.
package store
