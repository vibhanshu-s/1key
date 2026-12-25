# 1Key for Linux: a menu in the terminal

1Key for Linux is one file without a window. Type `1key` in a terminal and it opens a
menu: arrow keys, Enter, Esc. It needs nothing else installed, and works over SSH.
Two builds are made: `linux-amd64` (64-bit PCs) and `linux-arm64`.

**State of testing:** see [What has been checked](#what-has-been-checked).

## Using it

```sh
chmod +x 1key-v0.1.6-linux-amd64
./1key-v0.1.6-linux-amd64
```

The first start asks for a passphrase, shows six backup codes once, and offers to
install itself as the command `1key` in `~/.local/bin`. Then:

* **Saved keys**: add a key (type the first letters of the service), replace or remove it.
* **Agents**: connects Claude Code, Codex and others, and shows who is using 1Key.
* **Projects**, **Activity**, **Settings** (backup, codes, passphrase, updates).

When an agent wants a key, the question comes up in the menu by itself, with a
sound. Allowing it takes your passphrase. While the menu is open, agents can work;
closing it or the terminal ends that. To keep it open on a server, use tmux or screen.

Everything can also be done with commands, for scripts and for a second terminal:

```sh
1key run                  # instead of the menu
1key allow                # shows which program wants which key, asks for your passphrase
1key deny                 # refuses it
1key help                 # the rest
```

## What works and what does not

| | Linux | Windows |
|---|---|---|
| Saved API keys, passphrase, backup codes, backup and restore, activity | Yes | Yes |
| Agents make API requests; projects run with a stand-in for a key | Yes | Yes |
| "Allow everything saved here", for one session | Yes, in the menu | Yes |
| Signed updates | Yes, if the file is your own | Yes |
| Interface | Menu in the terminal | A window |
| Signing in to websites | **No**. Agents are not offered it, and get a clear answer if they try | Yes |

### Why website sign-ins are left out

A browser without a window could be started on Linux, but not with what 1Key promises:

* The user must be able to take over for two-factor codes, puzzles and unusual
  forms. Without a screen there is nothing to take over.
* On Windows 1Key closes the memory of the browser that holds the password to
  other programs. There is no such protection on Linux, so any program of the
  same user might read it.
* On servers and in containers Chromium often runs only with its sandbox off.

Logins that come with a restored backup stay encrypted and are listed, but cannot be used.

## Folders

| What | Where |
|---|---|
| Everything secret (datastore, key items, `run.json`) | `$XDG_DATA_HOME/1key`, else `~/.local/share/1key` |
| Settings (`onekey.json`: the port, no secrets) | `$XDG_CONFIG_HOME/1key`, else `~/.config/1key` |
| The program, if you let it install itself | `~/.local/bin/1key` |
| The private socket, while 1Key runs | `$XDG_RUNTIME_DIR`, else the data folder |

The secret part is not in `~/.config` because people publish that folder as
"dotfiles". If an earlier build left a 1Key in `~/.config/1key`, and there is none
in the data folder, it is used where it is. `ONEKEY_HOME` keeps everything in one
folder. Relative XDG paths are ignored. Folders are 0700, files 0600.

## Security

The rules are those of Windows (SECURITY.md): the menu calls the same code as the
window. What differs is how the system enforces them.

* **Memory.** Every 1Key process that holds or passes on something secret is
  non-dumpable: other programs of the same user cannot attach to it or read its
  memory, and a crash writes no core file. This now includes `1key mcp`. Only
  `1key exec` is not; it never holds a real key.
* **Who is asking.** The command line and `1key mcp` reach 1Key through a socket
  that only this user can open, in a folder only this user can open. The kernel
  itself names the process at the other end (`SO_PEERCRED`), and 1Key checks its
  start time, so a later process with the same number is not taken for it.
* **The screen.** The menu uses the terminal's second screen, so nothing of it stays
  in the scrollback. Secrets are never shown while typed. What agents write is
  stripped of control characters before it is drawn, so it cannot move the cursor,
  change the clipboard or imitate a question. **Not stopped:** the terminal program
  itself, tmux or screen can see what you type and what is shown, like any program
  that sits between you and 1Key.
* **Keys pressed too early.** A question ignores keys for its first 0.9 seconds, so
  something you were typing cannot answer it. Allowing always takes the passphrase.
* **Certificates.** `SSL_CERT_FILE` and `SSL_CERT_DIR` are ignored: any program can
  set them, and they choose whom 1Key trusts. Certificates your administrator
  installed for the whole system count.
* **root** can read everything, as an administrator can on Windows.

With `/proc` mounted `hidepid=2`, `1key exec` may not recognise the program it
started, and then refuses it.

## What has been checked

The menu is tested with the real program in a real pseudo terminal
(`TestMenuInTerminal`). On 2026-12-24 that ran **on Windows only**, where the test
build can switch the window off. The parts that exist only on Linux compile and pass
`go vet`, but **have not been run on Linux yet**. Run as a normal user, not root:

1. `go test ./...` and `go test -tags onekey_e2e ./cmd/1key`. Most important:
   `TestMCPCallerCanBeIdentified` and `TestPrivateSocketFolder` (without them no
   agent can connect), `TestMenuInTerminal`, `TestTerminalOnlyWithAgent`,
   `TestFreshMachineWalkthrough`, and the tests of `internal/procpeer`,
   `internal/store` and `internal/tui`.
2. **Expected to fail:** `TestOneKeyNetworkSilence_PRVR01` as a normal user. It
   watches the sockets of `1key run` through `/proc/<pid>/fd`, which 1Key hides on
   purpose. It needs root.
3. By hand: the menu over SSH and in tmux; installing it as a command; a real agent.
4. Debian or Ubuntu, Fedora (SELinux) and Alpine; x64 and ARM64.
