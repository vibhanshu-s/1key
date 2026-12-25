# Maintenance

## Rules

* Never change: encryption labels and formats (`internal/vault`,
  `internal/keyprovider`, `internal/audit`, backups), the SQL text of published
  versions (`internal/store/schema.go`), the marker `0x31415049`. Existing 1Keys
  would no longer open.
* New outside connections: see [EGRESS_INVENTORY.md](EGRESS_INVENTORY.md).
* `internal/gateway` must not import `vault` or `store`. Log only with `logx`.
* A repaired error gets a test that fails without the repair.
* Every test named in SECURITY.md must exist (a test checks it).
* Never use a real key or a real provider in a test: `internal/mockupstream`.
* Several texts in the window and in agent answers are compared by tests.

## Where to change what

| To change | Look in |
|---|---|
| A provider's address or style | `internal/onekey/providers.go`, `sites.go` |
| An agent that can be connected with a click | `internal/onekey/connect.go` |
| The window's page | `internal/onekey/ui/` (no build step), colours in DESIGN.md |
| The title bar | `internal/frame/draw.go` |
| The website | `website/src/`, then `node website/build.mjs` |
| Sign-in forms | `internal/browser/page.js` |

## The key for updates

Installed 1Keys accept only versions signed with one key (`internal/onekey/update.go`).
`node scripts/update-key.mjs <file>` makes it, once: the private half goes into that file,
outside the project, the public half into `internal/onekey/updatekey.go`.

* Keep a copy of the file on another device. If it is lost, no installed 1Key can be
  updated any more; people would have to download the next version by hand.
* If somebody else may have it, publish a version with a new key at once, and say so.
* Never change the format of `update-<system>.json` or the meaning of `1key version <number>` (it ends
  with 0 only for that version): older versions depend on both.

## A new release

1. Set the version in `internal/onekey` (`Version`) and `scripts/build-1key-dist.sh`;
   add it to CHANGELOG.md, and up to five short lines for users to `website/update-notes.json`
   (`notes` for Windows, `linux` for Linux). If the menu looks different, record its screens
   for the website again: `node website/terminal/record.mjs`.
2. Run `scripts/check.ps1` and the end-to-end tests ([TESTING.md](TESTING.md)).
3. `sh scripts/build-1key-dist.sh` builds twice, compares, and writes the programs for
   Windows and Linux (x64, ARM64), `SHA256SUMS` and the list of modules to `dist/`.
4. Start that very file and use it once by hand.
5. Create the release on GitHub with the files of `dist/`.
6. `node website/build.mjs --url https://<address> --key <file>` checks the program against
   `SHA256SUMS`, signs one `downloads/update-<system>.json` for each program, and puts all of it on the site in `website/site/`. Publish that folder. The address now is
   <https://1key-app.vercel.app> (Vercel project `1key-app`): in a copy of the folder,
   `npx vercel link --project 1key-app`, delete the `.env.local` it makes, then
   `npx vercel deploy --prod`. From then on, installed 1Keys offer this version.
7. In an installed older version, press **Check now** and **Update**.

`SHA256SUMS` proves that a file is whole, not who made it. For that a code-signing
certificate would be needed.

## If something goes wrong

| Report | Look at |
|---|---|
| "could not protect the browser window" | `internal/browser/shield_windows.go`: a helper process did not let itself be closed. It fails on purpose rather than fill in a password |
| "a temporary window folder is in use" in the log | Something (often a virus scanner) held a file; it is removed at the next start |
| A login form is refused | `TestSignInRefusals` lists the reasons |
| A new browser version calls its maker | `TestBrowserTalksOnlyToTheWebsite` names the address; block it in `internal/browser` |
| "damaged" | [STORE.md](STORE.md); the data is set aside, never deleted |
