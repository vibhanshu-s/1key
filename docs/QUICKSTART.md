# 1Key quickstart (captured walkthrough)

This is the real output of the scripted "fresh machine" walkthrough
(`TestFreshMachineWalkthrough` in `cmd/1key/e2e_test.go`), run on Windows on
2026-12-18. It drives the real `1key` binary from a brand-new data folder.

The only test-specific parts: (1) passphrases and keys are piped on stdin
instead of typed at the hidden prompt, (2) the binary is built with the
`onekey_e2e` tag so its proxy talks to a **local mock TLS server** instead of
`api.openai.com` (release binaries cannot do this), and (3) a random free port
is used instead of the default 4777. Temporary paths are shown as `<tmp>`.

**Measured: init to first successful agent call in about 2.034s of machine time;
the whole walkthrough below in about 8.61s.** For a person, the time is
mostly typing a passphrase and pasting a key: comfortably under two minutes.

## Keep a try-out vault separate with `ONEKEY_HOME` (PowerShell)

To try 1Key without touching your normal data folder, point `ONEKEY_HOME` at
an empty folder for that terminal session before `init` (it selects the data
folder). Run these from the folder that contains `1key.exe` (or put it on
`PATH` and write `1key` instead of `.\1key.exe`):

```powershell
$env:ONEKEY_HOME = "$env:TEMP\1key-try"
.\1key.exe init
.\1key.exe status
Remove-Item Env:ONEKEY_HOME
```

`1key` prints the selected folder at startup and in `1key status`. Running
`Remove-Item Env:ONEKEY_HOME` switches later commands back to the default
folder (`%APPDATA%\1key` on Windows). Use a fresh empty folder, not a folder
with other files.

## The walkthrough

```text
$ 1key init --port 53765
Setting up 1Key in <tmp>\home
Choose a passphrase (8+ characters). It encrypts your keys; 1Key cannot recover it if lost.

✔ 1Key is set up.
Next: start it with `1key run` (keep that terminal open), then in another terminal:
  1key add openai        # paste your key when asked
  1key use .             # connect the current project

$ 1key run   (in a second terminal)
✔ 1Key is running and unlocked.
  Proxy:     http://127.0.0.1:53765  (loopback only)
  Dashboard: http://127.0.0.1:53766/login?t=<one-time>
             (one-time link; run `1key dashboard` for a new one)
Keep this terminal open. Press Ctrl+C to stop (keys are wiped from memory).
$ 1key add openai
✔ Added openai (openai). It will only ever be sent to https://api.openai.com
Next: 1key exec -- <your agent>   (gives it a temporary key; or: 1key use <project folder>)

$ 1key use <tmp>\my-app
✔ Connected <tmp>\my-app to: openai
  Wrote <tmp>\my-app\.env (placeholders + local base URLs, no real keys):
    OPENAI_API_KEY=1k_uqfx…
    OPENAI_BASE_URL=http://127.0.0.1:53765/openai/v1
  Added .env to .gitignore.
Restart your agent (or reload .env) to pick these up.
These virtual keys stop working when 1Key locks or stops; run this again then.

# agent calls $OPENAI_BASE_URL/chat/completions with $OPENAI_API_KEY -> HTTP 200 {"ok":true,"path":"/v1/chat/completions"}

$ 1key list
NAME    PROVIDER  SENDS TO        KEY       PROJECTS  STATUS
openai  openai    api.openai.com  ••••••••  1         active

$ 1key list --placeholders
ID                   PLACEHOLDER  KEY     STATUS  EXPIRES                       PROJECT
ph_94b873d004f943df  1k_uqfx…     openai  active  2026-12-19T05:54:59.5596899Z  <tmp>\my-app

$ 1key rotate openai
The new key will only be sent to https://api.openai.com. Stop here if that is not right.
✔ Replaced the key behind openai. Connected projects use it from their next call.

$ 1key lock
Lock sent. Agent calls fail until `1key unlock`. To be certain, press Ctrl+C in the `1key run` window.

$ 1key unlock
✔ Unlocked.

$ 1key status
1Key 0.1.2
  Data folder:   <tmp>\home
  Running:       yes (pid 25460), unlocked
  Proxy:         http://127.0.0.1:53765
  Protection:    passphrase (Argon2id)
  Keys:          1   Active placeholders: 0   Active runs: 0

$ 1key unlock
1Key is already unlocked. Nothing to do.

# another program tries the agent's run key -> HTTP 403 {"error":{"code":"wrong_process","message":"This 1Key run key only works for the program `1key exec` started (and its child processes).","type":"1key_error"}}
$ 1key exec --max-requests 5 -- my-agent
1key: 1key.test.exe gets run-only keys for openai (no files written; they stop when it exits).
AGENT-OK 200

$ 1key status
1Key 0.1.2
  Data folder:   <tmp>\home
  Running:       yes (pid 25460), unlocked
  Proxy:         http://127.0.0.1:53765
  Protection:    passphrase (Argon2id)
  Keys:          1   Active placeholders: 0   Active runs: 0

$ 1key wrap opencode --rate 30
Paste this into your shell profile so typing opencode always runs it in 1Key strict mode.
1Key changes nothing on disk; you stay in control of your profile.

PowerShell (add to the file shown by: echo $PROFILE):
  function opencode { & '<tmp>\TestFreshMachineWalkthrough1053344994\001\1key.exe' exec '--rate' '30' -- (Get-Command 'opencode' -CommandType Application | Select-Object -First 1).Source @args }

bash / zsh (add to ~/.bashrc or ~/.zshrc):
  opencode() { '<tmp>\TestFreshMachineWalkthrough1053344994\001\1key.exe' exec '--rate' '30' -- "$(type -P 'opencode' 2>/dev/null || whence -p 'opencode')" "$@"; }

Keep `1key run` open in another terminal while you work.

$ 1key audit --limit 8
#   TIME                          EVENT        DETAILS
22  2026-12-18T17:55:01.9779373Z  run_ended    reason=ended run_id=run_a62a259c9a8f6e36
21  2026-12-18T17:55:01.949279Z   proxy_call   outcome=denied reason=wrong_process route=openai status=403
20  2026-12-18T17:55:01.904934Z   proxy_call   bytes_in=31 bytes_out=42 key=openai outcome=allowed project=run:1key.test reason=ok route=openai status=200
19  2026-12-18T17:55:01.898908Z   key_used     host=api.openai.com key=openai label=1key.test run_id=run_a62a259c9a8f6e36
18  2026-12-18T17:55:01.7726911Z  run_started  expires_at=2026-12-19T05:55:01Z keys=openai label=1key.test max_requests=5 pid=41196 run_id=run_a62a259c9a8f6e36
17  2026-12-18T17:55:00.5056353Z  proxy_call   bytes_in=31 key=openai outcome=denied project=<tmp>\my-app reason=upstream_redirect route=openai status=502
16  2026-12-18T17:55:00.5037951Z  key_used     host=api.openai.com key=openai project=<tmp>\my-app
15  2026-12-18T17:55:00.5014039Z  proxy_call   bytes_in=31 bytes_out=112 key=openai outcome=allowed project=<tmp>\my-app reason=ok route=openai status=401

$ 1key audit --verify
✔ Audit log verified: 22 entries, signatures and hash chain intact.

$ 1key doctor <tmp>\my-app
1Key doctor
  ✔ vault opens (<tmp>\home)
  ✔ 1Key is running (pid 25460)
  ✔ proxy listens on 127.0.0.1:53765 only (not reachable from this machine's network addresses)
  ✔ dashboard listens on 127.0.0.1:53766 only (not reachable from this machine's network addresses)
  ✔ no real API keys found in <tmp>\my-app
All good.

$ 1key dashboard
Open this one-time link in your browser:
  http://127.0.0.1:53766/login?t=<one-time>

$ 1key revoke openai
✔ Revoked openai. Every project placeholder for it stopped working.
Tip: also revoke or delete the key in your provider's dashboard if you think it leaked.

# agent call after revoke -> HTTP 403 {"error":{"code":"revoked","message":"This placeholder or its key was revoked. Run `1key use \u003cproject\u003e` to get a fresh one.","type":"1key_error"}}

# timing: init -> first successful agent call 2.034s; whole walkthrough 8.61s
```

## What to notice

* `1key add` reads the key at a hidden prompt (here: stdin) and never takes it
  as a command-line argument, so it can't end up in shell history or process
  lists.
* `.env` only ever contains `1k_…` placeholders and `http://127.0.0.1:…` base
  URLs. `.env` is added to `.gitignore` automatically.
* `1key list` shows `••••••••`: real keys are write-only.
* The audit log records each call's key name, project, status and byte counts,
  never the key or the request body, and `1key audit --verify` checks every
  signature and hash link.
* After `1key lock`, agent calls get HTTP 423. After unlocking, run `1key use` again (or
  start agents with `1key exec`): virtual keys end with each session. After
  `1key revoke`, they get HTTP 403 with a message saying what to do next.

## Try it with a real key (owner)

```sh
CGO_ENABLED=0 go build -trimpath -o 1key ./cmd/1key   # or use the released file
./1key init
./1key run                      # terminal 1; keep it open
./1key add openai               # terminal 2; paste your real key
mkdir /tmp/try-1key && ./1key use /tmp/try-1key
set -a; . /tmp/try-1key/.env; set +a
curl -s "$OPENAI_BASE_URL/models" -H "Authorization: Bearer $OPENAI_API_KEY" | head
```

On Windows PowerShell, load the variables with:

```powershell
Get-Content .env | Where-Object { $_ -match '^[A-Z_][A-Z0-9_]*=' } | ForEach-Object { $k,$v = $_ -split '=',2; Set-Item "env:$k" $v }
```
