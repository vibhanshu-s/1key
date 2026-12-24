# 1Key for Linux: terminal only

**Not released.** Only 1Key for Windows is. This page describes what the code does
when you build it for Linux yourself: a command-line tool without a window.
**It compiles and passes `go vet` for Linux, but has not been run on Linux yet**;
see [What must be checked on a real Linux computer](#what-must-be-checked-on-a-real-linux-computer).

## What works and what does not

| | Linux | Instead |
|---|---|---|
| Vault, passphrase, `init`, `add`, `list`, `rotate`, `revoke`, `remove`, `audit`, `doctor`, `port` | Yes | |
| `1key run`: proxy and control API on 127.0.0.1 | Yes | |
| `1key mcp`: agents list accounts and make API requests | Yes | |
| `1key allow`, `1key deny`: answer an agent in the terminal | Yes, Linux only | On Windows the window asks |
| `1key use`, `1key exec`, `1key wrap` | Yes | |
| Dashboard page (`1key dashboard`) | Yes, in your own browser | Optional; nothing needs it for API keys |
| The 1Key window (`1key` without a command) | **No**: says so and exits with 1 | `1key run` |
| `project_command`, `exec --ask`: agents start your project with a saved key | Yes, answered with `1key allow` | "For this session" exists only in the window of 1Key for Windows |
| Signing in to websites (`sign_in`, `page`) | **No**: agents are not offered it, and get a clear answer if they try. You are not asked for permission first | A saved API key, or 1Key on Windows |
| Restoring a backup, and opening 1Key with a backup code | **No**: both exist only in the window | Copy the data folder while 1Key is stopped |

### Why website sign-ins are left out

A headless Chromium could be started on Linux, but not with what 1Key promises:

* The user must be able to take over for two-factor codes, puzzles and unusual
  forms. Without a screen there is nothing to take over.
* On Windows 1Key closes the memory of the browser that holds the password to
  other programs (`Shield`). There is no such protection on Linux, so any
  program of the same user might read it.
* On servers and in containers Chromium often runs only with its sandbox off.

Logins saved on the dashboard stay encrypted and are listed, but cannot be used.

## Using it

```sh
1key init                 # once
1key run                  # keep it open: a second terminal, tmux or screen
1key add openai           # in another terminal
```

Add 1Key to your agent as an MCP server with the command `1key mcp`. The first
time the agent wants a key, `1key run` shows it. Answer in a terminal of your own:

```sh
1key allow                # shows which program wants which key, asks for your passphrase
1key deny                 # refuses it
```

If several questions are open, both list them and need the id. A permission ends
with the agent's session, or when 1Key locks.

## Folders

| What | Where |
|---|---|
| Everything secret (datastore, key items, `run.json`) | `$XDG_DATA_HOME/1key`, else `~/.local/share/1key` |
| Settings (`onekey.json`: the port, no secrets) | `$XDG_CONFIG_HOME/1key`, else `~/.config/1key` |

The secret part is not in `~/.config` because people publish that folder as
"dotfiles". If an earlier build left a 1Key in `~/.config/1key`, and there is none
in the data folder, it is used where it is. `ONEKEY_HOME` keeps everything in one
folder. Relative XDG paths are ignored. Folders are 0700, files 0600.

## Security differences from Windows

* **Allowing in the terminal** follows the window's rule: the passphrase is typed
  for that very question. The answer travels over the sealed channel
  (SECURITY.md, 1K-25), so the control token in `run.json` is not enough, and
  `1key allow` checks that the genuine 1Key asks exactly what it showed. On other
  systems the server refuses such answers, as before.
* **`1key mcp` is not closed to other programs of the same user.** All other
  commands except `exec` are non-dumpable. For `1key mcp` that would break 1Key:
  Linux then also hides `/proc/<pid>/fd`, which is how 1Key finds out which
  program is calling, and every agent would be refused. `1key mcp` never holds a
  saved key or the passphrase. But where the system lets programs of one user
  debug each other (`kernel.yama.ptrace_scope = 0`), another program could take
  over the session and *use* what that agent was allowed. Keep `ptrace_scope` at 1
  or higher. A Unix socket with `SO_PEERCRED` would remove this limit.

## What must be checked on a real Linux computer

Everything here was developed on Windows. On Linux, run as a normal user, not root:

1. `CGO_ENABLED=0 go test ./...`. These have Linux code that has never run:
   * `internal/onekey`: `TestMCPCallerCanBeIdentified` (**most important**: without
     it no agent can connect), `TestXDGFolders`, `TestSettingsAreKeptApartFromData`,
     `TestEarlierFolderIsStillUsed`.
   * `cmd/1key`: `TestTerminalOnlyWithAgent` (the whole flow above),
     `TestFreshMachineWalkthrough` (`exec` and memory protection).
   * `internal/procpeer`, `internal/store`, `internal/audit`: `/proc` reading,
     file locking, permissions, network file systems.
2. **Expected to fail:** `TestOneKeyNetworkSilence_PRVR01` as a normal user. It
   watches the sockets of `1key run` through `/proc/<pid>/fd`, which 1Key hides on
   purpose. It needs root, or an observer that works another way.
3. By hand: hidden passphrase prompts, and Ctrl+C at one gives the echo back;
   `1key allow` over SSH; `kill` on `1key exec` ends the program; `1key run` after
   its terminal was closed or it was killed.
4. A real agent (for example Claude Code) with `1key mcp`, against a mock API.
5. Debian or Ubuntu, Fedora (SELinux) and Alpine; x64 and ARM64; in a container,
   and with `/proc` mounted `hidepid=2`.
