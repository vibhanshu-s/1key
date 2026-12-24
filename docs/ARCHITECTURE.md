# Architecture

One Go program, `1key.exe`. Started without a command it is the app; the same file
is the command line and the MCP server that agents start. What it is for, and which test
proves each goal, is in [GOALS.md](GOALS.md).

```
agent ──MCP──> 1key mcp ──┐                         ┌─> gateway ──TLS──> the key's own host
program ──────────────────┼─ 127.0.0.1 ─> 1Key app ─┤
1key <command> ───────────┘                         └─> browser ───────> the login's own website
                                               │
                       1Key window <─private pipe─┤
                                               └─> vault ─> store (1key.db)
```

## Parts

| Path | Does | May not |
|---|---|---|
| `cmd/1key` | Commands, the app (window, tray, pages), `1key mcp` | |
| `internal/onekey` | The rules: items, permission, sessions, virtual keys, projects, backups, lock, the control endpoints and the window's page (`ui/`) | Open outside connections, except `localnet.go` on this computer |
| `internal/gateway` | Takes a request with a placeholder, checks it, puts in the real key, cleans the answer | Import `vault` or `store`, not even indirectly |
| `internal/browser` | Starts and drives the private browser, signs in, closes the browser's memory to other programs | |
| `internal/frame` | The window's frame on Windows: a process of its own without secrets | |
| `internal/vault`, `internal/keyprovider` | Encryption of items; the passphrase key ([VAULT](VAULT.md)) | |
| `internal/audit` | The signed, chained activity log | |
| `internal/store` | The SQLite file ([STORE](STORE.md)) | Repair or upgrade on its own |
| `internal/redaction`, `internal/logx` | Keep secrets out of messages; the only way to log | |
| `internal/procpeer` | Which program is at the other end of a local connection | |
| `internal/mockupstream` | A pretended provider for tests; only in builds with the tag `onekey_e2e` | Be in a release |
| `internal/archtest`, `internal/canary`, `internal/egress` | Tests of rules for the whole code | Be in a release |

## An API call

1. The agent calls `api_request`. `1key mcp` passes it to the app with the control
   token from `run.json`. The app finds out which program is calling from the
   system's connection table.
2. Not allowed yet: the window opens and asks. The passphrase typed there allows
   this agent this item.
3. The app sends the request through the gateway with a virtual key made for it.
4. The gateway checks host, path and placeholder. The vault decrypts the key in the
   same database transaction that writes the log entry, after comparing name,
   provider, address and style with what was encrypted.
5. The gateway sends it to that key's host only and removes the key from the answer
   while it streams.

## A sign-in

1. As above, up to the permission.
2. A frozen browser is started, put in a job that ends with 1Key, then run. Its
   memory and threads are closed to other programs, or nothing is filled in.
3. The saved link is opened. The form is checked and filled; the page gets a random
   stand-in, and the browser process puts the password in as the request leaves.
4. The page's text is cleaned of the login before the agent gets it.

## Locking

Locking wipes the KEK and the signing key, cancels calls under way, ends all agent
sessions and virtual keys, and closes the pages. A call holds one reference to the
open service from its start to its end, so a lock in between makes it fail with
"locked", never crash.

## Files

`%APPDATA%\1key` (or `ONEKEY_HOME`), open only to you and the system:

| File | Holds |
|---|---|
| `1key.db`, `-wal`, `-shm` | Items (encrypted), names, activity log |
| `1key.db-integrity.v1.json` | Check file, only while closed |
| `keys\*.json` | Keys wrapped by the passphrase |
| `recovery.json` | The passphrase, sealed under each backup code |
| `onekey.json` | Settings, no secrets |
| `run.json` | Address and control token while running. Before the setup it is in `waiting-<id>` in the cache folder (`%LOCALAPPDATA%\1key`), protected in the same way |
| `set-aside-*` | What was there before a restore or new start |

Agents start a copy of 1Key in `%LOCALAPPDATA%\Programs\1Key`
(`internal/onekey/keepcopy.go`). The browser's temporary profiles are in the user's cache folder under `1key` and are
deleted when a page closes. If a program holds one open longer than a few seconds,
1Key logs it and removes it at the next start.

## Decisions kept on purpose

* **Checks that seem double are kept** where they are at different borders: for
  example the form is checked in the page and the destination again when the
  request leaves.
* **Names with "1API"** in encryption labels, database markers and log event names
  are part of the data format.
* **`store.Migrate`** is not used by the program today. It is the only tested way to
  change the database later.
