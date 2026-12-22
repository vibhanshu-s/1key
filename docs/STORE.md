# The datastore

One SQLite file, `1key.db`, in 1Key's data folder (`internal/store`). It holds
the encrypted keys and logins, their names and websites, and the signed activity
log. Settings are in `onekey.json`, the wrapped passphrase keys in `keys\`.

## Settings of the database

| Setting | Value | Why |
|---|---|---|
| Driver | `modernc.org/sqlite v1.64.0`, `modernc.org/libc v1.80.1` | Pure Go: no C compiler, one program file |
| SQLite | 3.54.1, at least 3.51.3 checked at start | Older versions have a WAL bug |
| `journal_mode` | WAL | Readers do not stop the writer |
| `synchronous` | FULL | A confirmed write is on the disk |
| Writers | one connection, `BEGIN IMMEDIATE` | No lost updates |
| `busy_timeout` | 5 s, at most 30 s | Then an error, never a guess |
| `foreign_keys` | ON, checked | |

`1key.db.lock` is held while the store is open (Windows `LockFileEx`, Unix
`flock`), so a second program gets `ErrStoreLocked`. Network folders are refused
(`ErrNetworkFilesystem`), and so are links in place of the database file.

## Opening

`Open` never creates, repairs or upgrades anything; `Init` creates. Before SQLite
sees the files, the store checks under the lock:

1. the header, size and marker of `1key.db`;
2. the header and every checksum of the write-ahead file `1key.db-wal`;
3. the check file `1key.db-integrity.v1.json`, if there is no write-ahead file.

After opening: SQLite's version and settings, `quick_check`, and that tables,
triggers and versions are **exactly** the expected ones. 1Key also refuses extra
triggers and views (docs/SECURITY.md, 1K-21).

**After a crash.** 1Key calls `RecoverCrash` first: what an unfinished write left
at the end of the write-ahead file is cut off; other damage is refused. Every
write that was confirmed stays.

**Old frames at the end of the write-ahead file.** After SQLite reuses the file,
frames of an earlier round can remain behind the last commit. They are accepted
only behind a commit, if there are at least two with the same salt and matching
checksums. This is a rule about structure, not tamper-evidence: someone who can
write the file can make a crafted tail that passes.

## The check file

It holds the size and a SHA-256 of `1key.db`, written at a normal close and used
up at the next open. It finds accidental damage. It has no key, so it is no proof
against someone who can change both files; the secrets and the activity log are
authenticated on their own.

## Versions

| Version | Name | Adds |
|---|---|---|
| 1 | `base` | Markers and the list of versions |
| 2 | `vault_v1` | Providers, credentials, wrapped keys |
| 3 | 1Key | Virtual keys (display only) and names |

An unknown or newer version is refused, and so is a version 3 of another program.
Never change a published version; add the next one. The SQL text itself is
compared, so even its spacing counts. `store.Migrate` is kept because it is the
only way to raise the version later and its checks are shared with `Init`.

## Errors

| Error | Meaning |
|---|---|
| `ErrStoreNotInitialized` | Nothing there yet |
| `ErrStoreStateWithoutDatastore` | Key files exist, the database does not |
| `ErrStoreCorrupt`, `ErrStoreIntegrityMismatch` | Damaged; the second one is also the first |
| `ErrStoreSchema…` | Missing, unknown, newer or altered structure |
| `ErrStoreLocked`, `ErrStoreBusy` | In use |
| `ErrStoreIO`, `ErrStoreReadOnly`, `ErrStoreClosed` | Disk, rights, already closed |

Messages contain no paths and no text from SQLite.

## Non-secret metadata at rest

(ADR005-E9, RR-07.) Names, websites, usage and the activity log are stored in
plaintext SQLite files (`1key.db`, `-wal`, `-shm`). No field encryption or SQLCipher
is used for them. Turn on full-disk encryption (BitLocker, FileVault, LUKS) if
someone could take the disk. That is not a guarantee: it does not help on a
running or unlocked computer, nor for copies kept elsewhere. Keys and logins are
always encrypted by 1Key itself (VLT-01/INV-05). An outside check of this choice
is NOT RUN.

## Another database one day

Nothing outside `internal/store`, `internal/vault` and `internal/audit` uses SQL.
A move, for example to Postgres, would have to copy the rows preserving ids,
because the hash chain of the activity log and the ciphertext of every key are
bound to them. This is a note, not a plan.

## Not tested

A real power loss, Linux OFD and `flock` locks and Unix permission checks: NOT
RUN. Killing the program at many moments is tested on Windows
(`TestKilledProgramKeepsData`).
