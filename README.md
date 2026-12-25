# 1Key

Save website logins and API keys once. Let AI agents **use** them without ever
**seeing** them. Everything stays on this computer behind one passphrase.

Website and demo: <https://1key-app.vercel.app>

> **Early release.** 1Key passes its own tests, but it has not been used with real
> accounts yet and no outside security expert has reviewed it. Start with a login or
> key that you can replace. Details: [docs/FINAL_REVIEW.md](docs/FINAL_REVIEW.md).

## Start

1. [Download 1Key for Windows](https://github.com/vibhanshu-s/1key/releases/latest),
   and double-click it. Windows does not know the publisher yet and may show a
   blue warning: see [Install](#install).
2. Choose a passphrase, and save the backup codes it shows you. That is the
   whole setup: no account, no sign-up.
3. Click **Add**, paste a website link, choose login or API key, and enter it.
4. On the **Agents** page, click **Connect** next to your coding agent (Claude
   Code, Codex, Cursor, VS Code, OpenCode, Gemini CLI or Windsurf) and restart
   that agent. 1Key adds only its own entry to the agent's settings file. For
   any other MCP client the page shows what to add by hand.

You can move or delete the downloaded file, or download a newer one: your agents
start a copy that 1Key keeps in `%LOCALAPPDATA%\Programs\1Key`. Each time you open
1Key, that copy is made the same as the 1Key you opened. To remove 1Key, disconnect
your agents, quit 1Key, and delete that folder and the downloaded file.

1Key asks for your passphrase **once after each start of the computer**. You can
close the window, or minimise it to the system tray: 1Key stays ready for your
agents, and its icon in the tray opens the window again. **Lock** or **Quit** in
the tray menu, or in the window, ends that.

1Key itself needs no internet: opening it, saving and changing keys and logins,
and backups all work offline. Only what an agent does with a website or API
needs a connection.

Then just ask your agent, for example "check my open orders on shop.example".
The first time it wants to use something, 1Key shows you which agent and which
website, and asks for your passphrase to allow it. You can allow several items at once.

**Your own app needs an API key?** Save the key, open **Projects**, choose the
app's folder, the command that starts it and the keys it may use, and press
**Start**. Your code reads the key and the address of the API from environment
variables, for example `OPENAI_API_KEY` and `OPENAI_BASE_URL`; what it finds there
is a stand-in. An agent that builds the app for you can start it the same way.
1Key always shows you the folder, the command and the keys first. See
[Projects](#projects).

**Backup codes** open 1Key on this computer if you forget the passphrase. Any one
of the six works; you then choose a new passphrase and get new codes. Keep them
away from the computer: whoever has a code and your files can open 1Key.

**Make a backup** (Settings, or the button 1Key shows you) and copy the file to
a USB stick or your cloud storage. It is encrypted and opens only with your
passphrase. On a new computer, start 1Key and choose **I have a backup**. You
can change your passphrase in Settings; older backups keep the old one. Backup
codes are not in the backup file: it needs the passphrase.

**No account, no statistics.** 1Key connects only to websites you saved, when an agent or
project you allowed uses them, and to its own website for updates, if you want that. The
**Activity** page lists each website it connected to. (A website opened for a
sign-in can load parts from other sites, as in any browser.)

**Windows:** 64-bit, with Chrome, Edge or Brave for its window. **Linux:** 64-bit PC or
ARM64; type `1key` in a terminal for a menu with the same functions, except that it
cannot sign in to websites ([docs/LINUX.md](docs/LINUX.md)). The code also builds for
macOS, but nobody has run that.

## What an agent can do

```
agent --MCP--> 1key mcp --> 1Key app --> website or API
                            adds the key, or types the login itself
```

| Tool | What it does | What the agent gets |
|---|---|---|
| `list_accounts` | Lists what is saved | Names and websites only |
| `api_request` | Calls an API with a saved key | The answer, with the key removed |
| `sign_in` | Opens the website in a private window and signs in | The page, with the login removed |
| `page` | Reads, clicks and types on that page | The page, with the login removed |
| `project_command` | Says how to start your project with a saved key | A command, no key |

* A key only ever goes to its own API address. A login is only ever typed into
  the sign-in form behind the link you saved: a form with one name and one
  password, sent to the same website. `www.example.com` and `example.com` count
  as the same. If the website signs you in at another address (Trello does at
  `id.atlassian.com`), 1Key shows you that address and asks once whether to use
  the login there too. If the page has no form, 1Key presses its "Sign in" or
  "Continue with email".
* Some websites want your email address, some a username, some a phone number
  (type that in the username box). Save the one you use, or two: 1Key gives the
  website the one it asks for.
* Permission is per agent and per item, and ends when the agent closes or 1Key
  locks. Allowing needs your passphrase, because programs can click buttons.
* To let an agent work while you are away, tick **Everything else saved here too**
  when it first asks. It is then not asked about again until that session ends: when
  the agent closes, 1Key locks, you press **Disconnect**, or after 12 hours. It may
  then also start your projects with those API keys. Only typing a login at a new
  address is still asked. Tick it only for a task you would leave alone.
* Some API keys come with a username or ID (Kaggle, Twilio, Jira). 1Key asks for it
  below the key. For a website it does not know, the box is optional.
* Until the computer restarts, 1Key stays unlocked in memory, also while the
  computer sleeps or its window is closed. In Settings you can have it lock
  after some time without use, or when you close the window. An agent still
  needs your passphrase for each new item.
* **Two-factor (2FA):** 1Key enters the username and password, then stops at the
  2FA step and tells the agent to have you finish it. You type the one-time code
  yourself in the window 1Key opened; then the agent reads the page again. 1Key
  never stores a 2FA secret and never types a code.
* No password manager can sign in everywhere by itself. If a website asks for a
  puzzle, sends a code or link instead of asking for the password, or has an
  unusual form, 1Key says so and you finish in the window it opened. Some
  websites block automated sign-in; 1Key cannot change that.
* Once saved, nothing can be shown again, not even to you: only changed or
  removed.

## Projects

A project gets a stand-in for the key, and the stand-in works only in the program
that 1Key started for it, and in what that program starts. For each request 1Key asks
Windows which program sends it. Copied to another program, the stand-in is refused. It
ends when the project ends, when you press **Stop access**, or when 1Key locks.

What you allow is one folder, one command, one set of keys, and one program that may
start it (1Key itself, or a certain agent). Anything else is a new question. An agent
asks 1Key for the command to start a project (`project_command`), and gets this:

```sh
1key exec --ask --key openai -- npm run dev
```

What this does not do:

* Everything the project loads can use the key while it runs, also a package it
  installs. An agent that may change the project's files decides what the project does.
* A program that attacks the running project from outside can use its key. 1Key does
  not make other programs on your computer harmless.
* It works on this computer only. A published app needs a key of its own, in the
  settings of its host.
* The code must use the address 1Key gives it. Most API libraries read a variable or
  have a setting for it (`base_url`).

## What it does not protect against

* **What an allowed agent does.** After you allow it with your passphrase, the agent can act on
  that website or API as you. It just can't take the login or key with it.
* **An administrator-level program, a keylogger, or a replaced 1Key.** No
  password manager can stop those on the same computer. Don't run agents as
  administrator.
* **A malicious program that attacks the sign-in window itself.** 1Key closes
  the window's memory and threads to ordinary programs, and gives the web page a stand-in
  instead of your password; the real one is put in as the request leaves. A
  program made to hijack a running browser at just the right moment, or to take
  screenshots, can still see your username and the page after sign-in. (The 1Key
  window, where you type your passphrase, does not appear in screenshots on
  Windows, not even your own.) A few websites work on the
  password inside the page before sending it; 1Key does not sign in there, and
  you type the password in its window yourself. A website that prints your
  password back on its page puts it there itself; 1Key cannot prevent that. API keys never enter that window, so prefer
  them where a website offers them.
* **A fake 1Key window.** Any program can draw a window that looks like 1Key
  and ask for your passphrase. Only type it in the window that opened when you
  started 1Key, and be suspicious if one appears when no agent is working.
* **A forgotten passphrase without a backup code.** Nobody can recover it. On the opening screen,
  *I can't open it* lets you restore a backup or start again empty. What was
  there is moved to a `set-aside-` folder in 1Key's data folder, not deleted.
  To go back to it, close 1Key and swap the files in that folder with those next
  to it.
* **Damaged files.** 1Key says so when it opens and offers the same two ways out.
  If only the settings file (`onekey.json`) is damaged, the settings start again
  at their defaults and your items stay.
* **Another program uses 1Key's port (4777).** 1Key takes the next free one by
  itself, until its own is free again. Only a project connected with `1key use`
  has the port in its `.env` file: if it no longer connects, run `1key use .`
  there again.

No outside security expert has reviewed 1Key yet. Details, tests and known
weaknesses: [docs/SECURITY.md](docs/SECURITY.md).

---

# 1Key in the terminal

The rest of this page is the command-line way, which works with the same saved
items: `1key run`, `1key exec -- <program>`, `1key use`.

## How it works

```
your agent --(placeholder 1k_...)--> 1Key proxy on 127.0.0.1 --(real key, HTTPS)--> api.openai.com
                                     swaps the placeholder for the real key,
                                     only for that key's allow-listed host
```

* `1key add openai` stores the real key (typed at a hidden prompt or piped on
  stdin, never on the command line), encrypted with a key derived from your
  passphrase (Argon2id + AES-256-GCM envelope encryption).
* `1key use .` writes the placeholder and a local base URL into the project's
  `.env` (for example `OPENAI_API_KEY=1k_…` and
  `OPENAI_BASE_URL=http://127.0.0.1:4777/openai/v1`) and makes sure `.env` is
  in `.gitignore`. It never writes a real key anywhere.
* `1key run` starts the proxy (127.0.0.1 only) and a local dashboard. While
  it is unlocked, the key-encryption key is held in its memory, so any key can
  be decrypted on demand; lock it (`1key lock`) when you're not working. When a
  request arrives with a valid placeholder, 1Key puts the real key into the
  provider's auth header and sends the request **only** to that key's host
  over TLS. Everything else is refused: unknown, revoked or expired
  placeholders, other hosts, redirects, and placeholders smuggled elsewhere in
  the request. If the provider ever echoes your key back, 1Key scrubs it from
  the response.
* Every call is recorded in a signed, hash-chained audit log (provider,
  project, status, bytes): no keys, no request bodies.

Supported out of the box: **OpenAI, Anthropic, Google Gemini, OpenRouter**,
plus any **custom HTTPS host** with any of these key types (`--auth`):

| `--auth` | 1Key sends | Use for |
|---|---|---|
| `bearer` (default) | `Authorization: Bearer <key>` | most APIs |
| `basic` | `Authorization: Basic base64(username:key)`; put the username in the **Username for this key** box and the token in the key box (or type `username:key` in one box) | Kaggle (old key), older APIs |
| `x-api-key` / `x-goog-api-key` | that header | Anthropic- / Google-style APIs |
| `authorization` | `Authorization: <key>` | Linear, ClickUp, AssemblyAI |
| `authorization:<Word>` | `Authorization: <Word> <key>` | Discord (`Bot`), Deepgram (`Token`) |
| `header:<Name>` | `<Name>: <key>`; a name that starts with `X-`, or one of `Api-Key`, `Apikey`, `Api-Token`, `Xi-Api-Key`, `Private-Token`, `Ocp-Apim-Subscription-Key` | ElevenLabs, Azure OpenAI, Supabase, Figma |
| `query:<name>` | `?<name>=<key>` on the URL | APIs that only take a key in the URL (the provider may log URLs, so prefer a header) |

In the window, 1Key fills this in for the APIs of about 75 well-known services. If a key was saved
with the wrong method, or without its username, correct it under **Change**: the key
itself is not needed again.

Example: `1key add custom --name kaggle --host www.kaggle.com --auth basic`, then
paste `your_username:your_key`. `1key use .` writes `ONEKEY_KAGGLE_API_KEY`
(placeholder) and `ONEKEY_KAGGLE_BASE_URL`; your tool must send the placeholder in
the key's slot (or in `Authorization: Bearer`) to that base URL.

## Install

**Windows.** Get `1key-v0.1.6-windows-amd64.exe` from the
[releases page](https://github.com/vibhanshu-s/1key/releases/latest). There is no
installer. For the terminal, rename it to `1key.exe` and put it on your PATH.

**Linux.** Get `1key-v0.1.6-linux-amd64` (ARM computers: `linux-arm64`) from the same page. It
offers to install itself as the command `1key`:

```sh
chmod +x 1key-v0.1.6-linux-amd64
./1key-v0.1.6-linux-amd64
```

**Update.** When 1Key says that a new version is ready, press **Update**. It downloads
it, closes and opens again, and you enter your passphrase. **Check now** in Settings looks
at once; 1Key looks daily only if you say yes when it asks. It installs only what
its maker has signed. Up to v0.1.5, 1Key could not do this: download the new file once by hand,
open it, and answer **Yes** when it asks whether to close the older 1Key.

**You can move or delete the downloaded file.** On Windows, 1Key keeps a copy in
`%LOCALAPPDATA%\Programs\1Key`, which connected agents start, and which opens 1Key's window
when an agent needs it. An older downloaded file opens that copy if it is newer. To go back to an
older version, delete that folder first.

**Check the download.** In PowerShell, in the folder of the file:

```powershell
Get-FileHash .\1key-v0.1.6-windows-amd64.exe -Algorithm SHA256
```

On Linux: `sha256sum 1key-*`.

The result must be the value in `SHA256SUMS` on the releases page. This shows
that the file arrived whole. It does not prove who made it: 1Key has no paid
code-signing certificate, so Windows says "unknown publisher". If you are
unsure, build it yourself; with the same Go version you get the same file:

```sh
sh scripts/build-1key-dist.sh
```

## Two-minute quickstart

```sh
1key init                 # choose a passphrase
1key run                  # keep this terminal open (asks for the passphrase)
# in another terminal:
1key add openai           # your passphrase, then paste the key (both hidden)
cd ~/code/my-app
1key exec -- opencode     # recommended: virtual key only for this agent, no file
# or: 1key use .          # writes virtual keys into .env for this session
```

Then start your agent from that project so it picks up `.env`.

On macOS/Linux load `.env` with `set -a; . ./.env; set +a` (or direnv). On Windows PowerShell load it with:

```powershell
Get-Content .env | Where-Object { $_ -match '^[A-Z_][A-Z0-9_]*=' } | ForEach-Object { $k,$v = $_ -split '=',2; Set-Item "env:$k" $v }
```

| Agent | What to do after `1key use .` |
|---|---|
| **OpenCode** | Load `.env` into your shell (see the snippet above; or direnv), then start `opencode` in the project. Its OpenAI and Anthropic providers read `OPENAI_API_KEY`/`OPENAI_BASE_URL` and `ANTHROPIC_API_KEY`/`ANTHROPIC_BASE_URL`. |
| **Claude Code** | Load `.env` into your shell (see the snippet above), then run `claude`. It uses `ANTHROPIC_API_KEY` and `ANTHROPIC_BASE_URL`. |
| **Cursor** | Settings → Models: paste the `OPENAI_API_KEY` placeholder as the OpenAI API key and set "Override OpenAI Base URL" to the `OPENAI_BASE_URL` value. Cursor features that run on Cursor's servers cannot reach your local proxy; use 1Key for the tools and scripts you run locally. |
| **Codex CLI** | Load `.env` (see the snippet above), then run `codex`. It honours `OPENAI_API_KEY` and `OPENAI_BASE_URL`. |
| Your own code | Any OpenAI / Anthropic / Gemini / OpenRouter SDK that reads the standard env vars works unchanged. |

More: `1key list`, `1key rotate openai`, `1key revoke openai`,
`1key use . --expires 2h`, `1key audit --verify`, `1key dashboard`,
`1key doctor . --fix` (finds real keys in your project and moves them into 1Key).

## Verify network silence yourself

1Key opens two listening sockets, both on `127.0.0.1`: the proxy (default
port 4777) and the dashboard (random port). It makes **no** outbound
connection until your agent calls the proxy. Get the process id from
`1key status`, then:

```sh
# Windows
netstat -ano | findstr <pid>
# macOS
lsof -nP -i -a -p <pid>
# Linux
sudo ss -tnp | grep "pid=<pid>,"   # without sudo, Linux does not say whose they are
```

You should see only `127.0.0.1` listeners (plus local connections from the
CLI or your browser), and connections to your provider's host only while one
of your agent's requests is in flight. `1key doctor` also checks that the
proxy is not reachable from your machine's own network addresses. This is
tested in `TestOneKeyNetworkSilence_PRVR01` and documented in
`docs/EGRESS_INVENTORY.md`.

## Threat model in plain English

**1Key protects against:**

* An agent (or a prompt-injected tool) **reading and exfiltrating your key**:
  it only ever sees a placeholder, which is worthless off your machine.
* Keys **committed to git or pasted into chats/logs**: `.env` only holds
  placeholders, and `.env` is git-ignored automatically.
* A placeholder being used to **send your key somewhere else**: the key only
  ever goes to the one allow-listed host for that key, over verified TLS;
  redirects and other hosts are refused.
* A malicious **web page** talking to the local proxy or dashboard: browser
  origins, DNS-rebinding Host headers and cross-site requests are rejected,
  and the dashboard needs a one-time login link plus a CSRF token.
* A stolen **laptop disk or backup**: keys are encrypted at rest under your
  passphrase.

**1Key does NOT protect against:**

* **Use (not theft) while unlocked.** An agent with a shell on your machine
  can call the proxy while 1Key is unlocked, and so can spend your quota. It
  just can't take the key with it. Lock 1Key (`1key lock`) or stop it when
  you're not working, use `--expires`, and watch `1key audit`.
* **An administrator-level program, or determined malware.** 1Key refuses
  other programs access to its memory, but administrators can override that.
  Malware under your own account can still log your keystrokes, replace the
  `1key` program, or read `run.json` (the local control token) to *use* keys.
  Don't run agents as administrator.
* **A weak passphrase.** Argon2id slows guessing; it cannot fix "password1".
* **Provider-side issues.** If the provider leaks or logs your key, 1Key
  can't help. Rotate keys at the provider if you suspect a leak.

## Strict mode: no `.env`, keys locked to one program

Every virtual key is temporary: `.env` ones last 12 hours at most by default
(`--expires`, up to 7 days) and all of them end when 1Key locks or stops; run
`1key use` again afterwards. A saved real key can never be displayed, only
edited (replaced) or expired.

`.env` placeholders are convenient, but any program running as you can read
`.env` and use the placeholder while 1Key is unlocked. Strict mode removes that.
Keep `1key run` open in another terminal, and add at least one key with
`1key add` first. The launched program gets the same placeholder and base-URL
environment variables that `1key use` writes to `.env`, but only in its own
environment (no file is written):

```sh
1key exec -- opencode              # or: 1key exec --max-requests 500 --rate 60 -- claude
1key exec -- cmd /c set OPENAI_    # harmless check on Windows: shows the run-only variables
1key exec --ask --key openai -- npm run dev   # 1Key asks in its window, not here
1key wrap opencode                 # prints a shell function so plain `opencode` does the above
```

* **Nothing on disk.** The run key exists only in 1Key's memory and in the
  launched program's environment. Other programs running as you can read a
  process's environment, which is why the next point matters.
* **Bound to that program.** For every request, 1Key asks the operating system
  which process opened the connection. Only the program `1key exec` launched,
  or its child processes, are served. A copied run key used from any other
  program gets `403 wrong_process`.
* **Ends with the program.** The key stops working when the program exits,
  when you run `1key revoke --run <id>` or `1key lock`, or at its expiry
  (default 12h).
* **Limits.** `--max-requests N` (a total) and `--rate N` (per minute) apply to
  each key in the run.

**What strict mode does not stop** (it would need a separate OS account or a
sandbox for the agent):

* a program running as you that reads 1Key's `run.json` control token and uses the
  control API: it can lock 1Key, end runs, or make 1Key ask you for permission. A run
  of its own it gets only if you allow it or it has your passphrase;
* a program running as you that deliberately attacks the agent: debugging or
  injecting code into it, or (on Windows) starting a process that claims the
  agent as its parent;
* anything the agent's own child processes do (package install scripts,
  tools it runs): they are trusted like the agent;
* administrators and root.

So strict mode stops a leaked or copied key from being used anywhere else.
It does not make a malicious program running as you harmless.
Supported on Windows and Linux; on other systems `1key exec` refuses to
start (use `1key use`).

## Honest limitations of v0.1.6

* Single user, single machine: **no teams, no remote/server mode.**
* Policies are only: a host allow-list per key, virtual keys that always expire,
  revoke, and (strict mode) request budgets and rate limits. **No spend
  limits** (1Key does not read provider bills).
* Passphrase protection only; the OS credential-store provider is not
  included. **No hardware-backed claims.**
* One key per provider per project (`OPENAI_*` points at one key).
* `1key remove` revokes the key and deletes it from 1Key's lists; the
  encrypted copy in the vault database is overwritten. Delete the key at your
  provider too: 1Key cannot switch it off there.
* WebSocket/realtime APIs are not proxied.
* On Windows, 1Key gives its data folder and files a protected DACL with only
  your account and SYSTEM (no inherited ACEs); administrators and processes
  running as you retain the access described under "1Key does NOT protect
  against".

---

# For developers

| Read | For |
|---|---|
| [ARCHITECTURE](docs/ARCHITECTURE.md) | The parts and how a request passes through them |
| [API](docs/API.md) | Commands, agent tools, local endpoints, errors |
| [SECURITY](docs/SECURITY.md) | What is protected, how, by which test, and what is not |
| [TESTING](docs/TESTING.md) | How to run the tests, and what has never been run |
| [MAINTENANCE](docs/MAINTENANCE.md) | Changing, building and releasing |
| [DEPENDENCIES](docs/DEPENDENCIES.md), [SBOM](docs/SBOM.md) | What is used and why |
| [EGRESS_INVENTORY](docs/EGRESS_INVENTORY.md) | Every connection 1Key makes |

## Checks

```powershell
powershell -ExecutionPolicy Bypass -File scripts/check.ps1
```

```sh
sh scripts/check.sh
```

Both build, vet and test on this computer, then build and vet for windows/amd64,
linux/amd64, linux/arm64, darwin/amd64 and darwin/arm64. The second part only
compiles: here, Linux OFD file locks and Unix permission tests are NOT RUN.
`.github/workflows/linux.yml` runs them on real Linux, x64 and ARM64, on GitHub after
every push. On macOS nothing has been run. Details: [docs/TESTING.md](docs/TESTING.md) and
[docs/CROSS_PLATFORM_CHECKS.md](docs/CROSS_PLATFORM_CHECKS.md).

One rule is checked by a test: `internal/gateway`, which talks to the internet,
must not import `internal/vault` or `internal/store`, not even through another
package. The check uses `go list` for each build context (windows/amd64,
linux/amd64, linux/arm64, darwin/arm64) with the default build tags; other
systems and tags are not covered.

## Toolchain

A stable Go 1.27.5 or newer is required. `go.mod` has `go 1.27.1` as the language
minimum and pins `toolchain go1.27.5`; the scripts set `GOTOOLCHAIN=local`, so
no toolchain is downloaded by itself. Module dependencies are pinned in `go.mod`
and `go.sum`: `modernc.org/sqlite v1.64.0` (the datastore),
`golang.org/x/crypto v0.62.0` (Argon2id) and `golang.org/x/sys v0.51.0` (Windows
calls). Indirect dependencies are pinned there too and listed in
[docs/SBOM.md](docs/SBOM.md).

## License

MIT, see [LICENSE](LICENSE). The parts inside the program have licenses of their
own: [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt).
