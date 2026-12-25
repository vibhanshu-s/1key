# Changelog

## v0.1.6 (Windows and Linux, 2026-12-25)

**First version for Linux**

- 1Key for Linux is a menu in the terminal: type `1key`, use the arrow keys. It saves API keys, connects coding agents, asks you when one wants a key, and has backup, codes, activity and settings like the window on Windows. It cannot sign in to websites; that needs the window. See [docs/LINUX.md](docs/LINUX.md).
- It can install itself as the command `1key`, and updates itself like 1Key for Windows.

**Closed gaps in security**

- Another program could name the certificates that 1Key trusts, through the environment variable `SSL_CERT_FILE` or `SSL_CERT_DIR`. Together with control of the network, it could then have read what 1Key sends to an API, the key included. 1Key now ignores these variables. 0.1.5 and earlier are affected.
- On Windows, only code signed by Microsoft can now be loaded into any 1Key process that holds or passes on something secret. Before, this held for the window's frame only.
- The browser for website sign-ins no longer asks Google for a spelling dictionary, which Chromium does on some computers.
- A crash can no longer leave a copy of 1Key's memory in a Windows error report.
- Backup codes copied in 1Key stay out of Windows' clipboard history and off your other devices, and leave the clipboard after a minute. If a key or password you just saved is still in the clipboard, 1Key offers to clear it.

**The window**

- When an agent asks, the box for your passphrase is always in sight. Before, a long question pushed it half out of the window.
- Together AI's API has a new address, which 1Key now fills in. A key already saved keeps the old one.

**Updates and agents**

- **1Key updates itself.** When a new version is there, 1Key says so in its window: press **Update**, and it downloads the new version, closes, and opens again. You enter your passphrase; everything you saved stays. It installs only what 1Key's maker has signed, and never an older version. From an earlier version, download this one by hand once more.
- 1Key looks for a new version only if you want it to: with **Check now** in Settings, or once a day if you say yes when it asks. It then fetches one file from its own website and sends nothing you saved. This is the first connection 1Key makes for itself, so its pages no longer say that it contacts nobody.
- Opening an old downloaded 1Key file after an update opens the new version. Before, the old file would have taken its place.
- Opening a newer downloaded 1Key while an older one is running asks whether to close the older one. Before, it only showed the old window, so it looked as if the update had not worked.
- If an agent needs 1Key while it is closed, 1Key's window opens, and the agent tells you to enter your passphrase. Before, the agent could only report an error, and after the 1Key file was moved nobody knew which file to open. If you chose **Quit**, it stays closed until you open it or sign in to Windows again.
- Opening 1Key now also corrects agents that start another downloaded 1Key file, and entries that Claude Code keeps for a single project. Before, these stopped working when that file was moved or deleted.

## v0.1.5 (Windows, 2026-12-24)

- New page **Projects**, for apps you build that need an API key. Choose the folder, the command and the keys, and press **Start**: 1Key shows exactly what will run, and asks for your passphrase. The app gets a stand-in for the key that works only in the program 1Key started and in what that starts, and only until it ends. Until 1Key locks, the same start needs no new question.
- Agents can start your project the same way, with `1key exec --ask --key <name> -- <command>`: 1Key asks you in its window, so the agent needs neither your passphrase nor the key. 1Key tells connected agents how, and which environment variables hold the key and the address.
- **Allow for this session.** Tick **Everything else saved here too** when an agent asks, and it can work on without another question until it closes, 1Key locks, you press Disconnect, or 12 hours have passed. The window lists what that covers before you type your passphrase. It includes starting your projects with those API keys. A login at a new address is still asked.
- API keys that come with a username: 1Key asks for it right below the key, with the website's own name for it (Twilio: "Account SID"). Before, the box was hidden under "How the key is sent". A new key keeps the username, or takes a new one.
- A username entered for a key that itself contains `:` was dropped without a word, and the key did not work. Now it is always sent. If such a key does not work, replace it once under **Change**.
- Keys can be sent in more ways: alone or behind another word in `Authorization` (Linear, Discord's `Bot`, Deepgram's `Token`), and in headers such as `xi-api-key`, `api-key` and `PRIVATE-TOKEN` (ElevenLabs, Azure OpenAI, GitLab). 1Key did not accept these before. It now fills in address and method for about 40 more APIs.
- **Change** can correct how a key is sent and which username goes with it, without the key itself. Many websites show a key only once.
- If a provider does not accept a key, the agent is told what you can correct in 1Key, and not to ask you for the key.
- Agents have a new tool, `project_command`, for starting your project with a saved key, and are told that 2FA codes are yours to enter.
- Saving a website login failed every time with "1Key hit an internal error" in a 1Key first set up in the early hours of 2026-12-18. The same went for keys sent as username and key, in a header of their own or in the address. Unlocking 1Key now brings what is saved there up to date; nothing has to be entered again. Backups made by such a 1Key are covered too.
- `www.example.com` and `example.com` count as the same website when signing in. Before, 1Key refused if the website sent it from one to the other. 
- Many websites sign you in at another address: Trello at `id.atlassian.com`, Wikipedia at `auth.wikimedia.org`. 1Key used to stop there. Now it shows you that address and asks, with your passphrase, whether to use the login there too. The answer is saved with the login, so it asks once. Without your yes nothing is typed there.
- 1Key finds the sign-in form on many more kinds of page: buttons that stay grey until something is typed, that sit outside the form, have no words or say "Log in / Sign up"; pages in other languages; a form for new accounts next to the sign-in; forms in a frame of the same website; forms behind "Sign in", "Continue with email", "I already have an account" or "Sign in with password instead". It never presses anything that leads to another website.
- Eleven more kinds of sign-in page work: with text already in the page's search box or a country code filled in; with a link, a plain box or a button in its own words instead of a "Sign in" button; with a passkey, a phone number or a choice of methods first; and with the sign-in behind a menu or "My account".
- Some pages hold a second, invisible password box. 1Key could fill in that one and leave out the email address. It now uses only what a person can see.
- The username box also takes a phone number, for websites that ask for one.
- When 1Key cannot finish, it says why instead of "no sign-in form": the website checks for a person, sent a code or link instead of asking for the password, wants a phone number or another box filled in, or shows a form that belongs to another website.
- The saved link can now be a page that shows its sign-in form only after "Sign in" is pressed, such as a home page.
- 1Key waits until a sign-in form has loaded what it needs, and until the website has really sent it. Before, it could press the button before a check such as reCAPTCHA was there, or give up while the check was still running, and then blamed the website for it.
- A login can hold an email address and a username, and one of them is enough. With both, 1Key gives the website the one it asks for, also when it asks for one after the other. If a website insists on an email address and only a username is saved, 1Key says so. Logins already saved keep working; what is missing can be added under **Change**, where everything left empty stays as it is.

## v0.1.4 (Windows, 2026-12-23)

- Choosing a passphrase that guessing programs try first (`Passw0rd`, `qwerty123`, a date) is refused. An existing one still opens 1Key; change it in Settings.
- Keys are also removed from API answers when they come back as hex, base64, reversed, as UTF-16 or in other letter case. A key that an API splits up or encrypts still gets through.

## v0.1.3 (Windows, 2026-12-23)

- Moving or deleting the 1Key file no longer cuts off connected agents. They now start a copy that 1Key keeps in `%LOCALAPPDATA%\Programs\1Key`. Opening 1Key makes that copy the same as the opened file, also if another program changed it, and moves entries that depend on the opened file over to it.

## v0.1.2 (Windows, 2026-12-23)

- If another program uses 1Key's port, 1Key takes the next free one instead of showing "the port is taken" and stopping.
- Starting 1Key while an earlier one is just starting or closing waits for it instead of showing "data is in use".
- Starting 1Key twice before it is set up shows the window that is already open.
- An agent that was connected to a 1Key file that has since been moved, deleted or replaced failed to start it in every session (Claude Code: "needs to reconnect"). Opening 1Key once now corrects the path in the agent's settings. Entries that still work are not touched.

## v0.1.0 (Windows)

First, early release. Windows x64 only. What has not been proven yet is in
docs/FINAL_REVIEW.md.

### Repaired in the clean-up before the release (2026-12-23)
- An API answer that broke off halfway was passed on as if it were complete. Agents are now told that it is cut off, and it is marked in Activity.
- 1Key could crash if it was locked or replaced at the very moment an agent made a call.
- Signing in could fail with "could not protect the browser window" on a busy computer, although nothing was wrong.
- The private browser's temporary folder could stay behind after a page was closed while the computer was busy.
- Replacing a key accepted a 1Key placeholder in place of a real key.
- If importing keys or connecting a project failed halfway, 1Key did not say when undoing it had failed too.
- `1key mcp` ends at once when it is asked to stop.
- `"json": null` in an API request sent the word `null` as its body.
- If the private browser's own password saving could not be turned off, 1Key opened it anyway. Now it does not.
- The title bar has the colours of the finished design.
- Code and files that 1Key does not use were removed (docs/REFACTORING.md).

### Fixed in the UX/security fix round (2026-12-18)
- Dashboard: every browser `prompt()`/`confirm()` replaced with in-page `<dialog>` elements (masked password fields, Esc cancels, focus returns to opener, Enter submits, errors inside the dialog, secrets cleared); narrow windows show Keys and Projects as labelled cards with no horizontal page scroll; Activity details render as readable fields with path-boundary wrapping (UX-01/04/05, HIGH visible secrets).
- Windows: the data folder and its files get a protected DACL (current user + SYSTEM only, no inheritance) on new installs, existing folders and atomic writes; `run.json`'s control token is written only into a secured file (security review F-01).
- `.env` symlinks and other non-regular `.env` files are refused before reading (F-02).
- `1key unlock` reports "already unlocked" and exits 0 when the running process is unlocked (UX-02).
- Key validation splits empty, too-short, too-long and bad-character errors; cancelled hidden prompts say nothing changed.
- Dual `Content-Length` + `Transfer-Encoding` ambiguity documented with a no-desync test (F-03); passphrase re-verification uses the active KEK version (F-05); docs add PowerShell `.env` loading and `ONEKEY_HOME` (F-04, UX-03).

### New app (2026-12-22)
- Double-click `1key.exe`: one window, one passphrase, no other setup.
- Save website logins as well as API keys, starting from a link.
- MCP server (`1key mcp`): agents use what is saved without seeing it, and only after you allow it with your passphrase. 1Key signs in to websites itself in a private browser window.
- `use` and `exec` ask for the passphrase, so no other program can hand itself access.
- Encrypted backups, and restoring one on a new computer.
- Change your passphrase. An interrupted change cannot lock you out.
- 1Key can lock itself after some time without use.
- The 1Key window uses about a third of the memory it did.
- If 1Key crashes, its browser windows close with it.
- If the saved data is damaged, or the passphrase forgotten, the window offers to restore a backup or start again. What was there is set aside, never deleted.
- `1key port <number>` for when another program has 1Key's port.
- New design, plain-language activity page, light and dark.

### A small window for every day (2026-12-22)
- The passphrase is asked once after each start of the computer. Closing the window keeps 1Key ready for your agents; it comes back when an agent asks or you start 1Key again. *Quit 1Key* and *Lock* end that. The earlier behaviour (locking after a time, or with the window) is in Settings.
- Six backup codes at setup, to download or copy. One opens 1Key if you forget the passphrase; you then choose a new one and get new codes.
- *Connect* and *Disconnect* for Claude Code, Codex, Cursor, VS Code, OpenCode, Gemini CLI and Windsurf, showing what is set up and what is connected now.
- Adding is three short steps: website, login or API key, details. *Change* and *Remove* for what is saved.
- The Activity page lists every website 1Key connected to.
- New minimalist design in a small window.
- New Kaggle tokens (`KGAT_…`) are recognised and sent the right way.
- A passphrase needs at least 8 characters (the window asked for 12).

### A safer window (2026-12-22)
- When an agent asks, 1Key shows **why**: the agent's own words, beside the request 1Key would really make first. Both `api_request` and `sign_in` now ask agents for a reason; it is also kept in Activity.
- Windows: the 1Key window does not appear in screenshots or screen sharing.
- Windows: new title bar with *Minimise* (to the system tray) and *Close*, and a tray icon to open, lock or quit 1Key.
- The window talks to 1Key over a private pipe. No network port is involved any more.
- Windows: with Edge installed the window runs only Microsoft-signed code, so other programs cannot load theirs into it. All browser threads are closed to other programs.
- Commands get a fresh key for every call (X25519 with ML-KEM-768): recorded calls stay closed even if the passphrase leaks later. An older `1key` command does not work with a newer 1Key that is running, and the other way round.

### Linux: terminal only (2026-12-22)
- 1Key for Linux has no window and does not sign in to websites; both say so clearly. API keys work over MCP, `use` and `exec`. Built and vetted, not yet run on Linux: docs/LINUX.md.
- `1key allow` and `1key deny` answer an agent in the terminal, with your passphrase for each allowed question (Linux only).
- `1key mcp` no longer hides itself on Linux. By Linux's own rules 1Key could not have told which program was calling and would have refused every agent.
- Linux keeps secrets in `~/.local/share/1key` and settings in `~/.config/1key` (XDG).
- 1Key is under the MIT license.
- A username saved with a key gets the same length and character checks as the key, and pasting a 1Key placeholder is caught there too.
- Stopping `1key exec` with a termination signal now also stops the program it started.

### Two-factor, combined keys, no browser password prompt (2026-12-22)
- **2FA:** when a website asks for a two-factor code after the password, 1Key stops and tells your agent to have you finish it in the sign-in window. 1Key never stores a 2FA secret and never types a code.
- **Keys that need a username** (such as an old Kaggle key) take the username in its own box; no more typing `username:key`.
- The private sign-in browser no longer shows Chrome's "Save password?" bubble, and its own password manager and autofill are turned off.
- A few more APIs are recognised from their website (Together, Fireworks, AI21, Voyage, and others).

### Fixed after the strict reviews (2026-12-22)
- With more than about 20 saved items, or answers over 8 KB, the window and agents got an error. Answers now arrive whole.
- What an agent got back depended on all saved passwords, so it could try out short passwords of items it was not allowed to use.
- An interrupted setup could leave a 1Key that no passphrase opened. Setup and restore now build everything aside and put it in place last.
- Every new backup is restored on trial before 1Key says it is made. An altered activity log no longer stops a restore; you are told about it.
- Secret codes in a saved sign-in link are removed from what agents see.
- The private sign-in browser no longer lets Chrome, Edge or Brave contact their makers by themselves. Edge used to send them the addresses of the pages opened.
- Pressing Escape twice on an agent's question no longer hides it, and those after it.
- Automatic locking no longer cuts off an agent at work.
- After 1Key was killed (Task Manager, a forced restart), its good data could be called damaged. It now opens with everything that was saved.
- Editing or expiring a login closes the pages that were opened with the old one. An agent could read the old login there.
- If starting again or restoring fails halfway, the 1Key from before is put back.
- An API that repeats your key in an error message can spell it differently (`+` as `\u002B`, `&#43;` or `%2B`). The key is now removed however its characters are escaped. Before, an agent could read a key that contains such characters.
- A damaged settings file no longer keeps 1Key from starting.
- A locked window no longer keeps names of items or agents in the background, and a late answer cannot fill it again or send you back to the passphrase screen.
- An agent's question is no longer held back while another dialog is open.
- A damaged check file no longer makes good data count as damaged, and more kinds of damage after a crash are noticed.
- Messages in the window no longer name terminal commands. Spaces in a name become dashes.
- Buttons stay in sight in very small windows.
- An agent's call no longer waits minutes when its page closes meanwhile.

### Security
- A saved or new key cannot be sent elsewhere by changing 1Key's database: the destination is checked against what the key was encrypted with.
- `add`, `rotate`, `remove`, `unlock`, `dashboard` and `doctor --fix` ask for your passphrase and send secrets only after the running 1Key has proved it is yours. `revoke` asks too, and the dashboard encrypts everything it sends.
- Expiring, replacing or removing a key now erases its encrypted copy from the database. Also delete the key at the provider: 1Key cannot reach copies made earlier.
- Editing a key shows where it will be sent and refuses to save if that changed.
- Other programs, including your own account's, are refused access to 1Key's memory (Windows, Linux). Administrators are not stopped.

### Changed
- Every virtual key is temporary: `.env` keys last 12 h by default (max 7 days) and end when 1Key locks or stops. `use` and `doctor --fix` now need a running 1Key.
- Dashboard: saved keys can only be edited or expired; new Sessions page with running agents.
- Memory used while unlocking is returned straight away.

### Added
- Strict mode: `1key exec -- <program>` gives a program run-only keys held in memory, never in a file. The keys are bound by the OS to that program's process tree and end when it exits, on `revoke --run`, on lock or at expiry. Optional `--max-requests` and `--rate`. `1key wrap <program>` prints a shell function. Windows and Linux; other OSes refuse. Limits are in SECURITY.md weakness 11.
- More key types for custom hosts: `basic` (username:key → HTTP Basic), `header:<Name>`, `query:<name>` (in addition to bearer, x-api-key, x-goog-api-key).
- `1key` CLI: `init`, `run`, `add`, `list`, `rotate`, `revoke`, `remove`,
  `use`, `lock`, `unlock`, `status`, `audit` (`--verify`), `dashboard`,
  `doctor` (`--fix`), `version`.
- Passphrase KEK provider (Argon2id + AES-256-GCM, versioned wrapped items).
- Placeholder keys (`1k_…`, 240 random bits, SHA-256 digest stored) bound to
  a key, a project and an optional expiry.
- Loopback proxy with base-URL mode for OpenAI, Anthropic, Google Gemini,
  OpenRouter and custom HTTPS hosts; key swap only toward the key's
  allow-listed host; response scrubbing; refusal of rebinding, browser
  origins, smuggling, redirects, revoked/expired/unknown placeholders.
- Local dashboard (Keys, Projects, Activity, Settings) on 127.0.0.1 with
  one-time login link, session cookie, CSRF token, strict CSP, offline assets.
- Store migration v3 `onekey_v1`.
- Signed audit entries for every key change and proxied call.
- Tests: mock TLS upstream for every provider mode, canary leak tests,
  security refusal tests, network-silence socket test, fresh-machine
  walkthrough, fuzz targets for the scrubber, proxy, `.env` writer and key
  scanner.

### Not included (see README "Honest limitations")
- Teams, remote/server mode, quotas, OS credential-store provider,
  hardware-backed or post-quantum claims, key purge, WebSocket proxying.
