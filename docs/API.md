# Interfaces

Everything here is for this computer only. None of it returns a saved secret.

## Commands

`1key help` lists them. All commands return 0 on success, 1 on an error, 2 on wrong
use; `1key exec` returns the exit code of the program it started.

| Group | Commands |
|---|---|
| App | `1key` (opens the window), `mcp` |
| Start | `init`, `run`, `add`, `use` |
| One program only | `exec -- <program>` (`--ask --key <name>`: asks in the window), `wrap` |
| Everyday | `list`, `rotate`, `revoke`, `remove`, `lock`, `unlock`, `status`, `audit`, `dashboard`, `doctor`, `port`, `version` |
| Linux | `1key` alone opens the menu. For a second terminal: `allow`, `deny` |

## Tools for agents (MCP over standard input and output)

Start `1key mcp`. One JSON-RPC message per line.

| Tool | Input | Output |
|---|---|---|
| `list_accounts` | | Names, websites, kind (`api`, `login`); for API keys the environment variables a project gets (`env_key`, `env_base`) |
| `api_request` | `account`, `url`, `reason`; optional `method`, `query`, `headers`, `json` or `body` | `status`, `headers`, `body`; `base64` for binary; `truncated` if longer than 1 MB **or broken off by the provider**; `note` from 1Key if the provider refused the key (401) |
| `sign_in` | `account`, `reason` | The page after signing in, or what the user must finish by hand |
| `project_command` | `accounts`, `folder`, `command`, `reason` | The command that starts the project (`1key exec --ask ...`), once the user has allowed it. Starts nothing and returns no key |
| `page` | `account`, `do` (`read`, `open`, `click`, `type`); `ref`, `text`, `enter`, `url`, `from` | The page |

`"json": null` means "no body". Headers that 1Key sets itself (`Authorization`,
`Host`, `Cookie`, ...) are ignored. When its input ends or it is told to stop,
`1key mcp` ends and its permissions end with it.

## The proxy (`http://127.0.0.1:4777/<key name>/...`)

For programs that take a base URL. Send the placeholder `1k_...` where the key would
go. Errors are JSON, `{"error":{"code","message","type":"1key_error"}}`:

| Status | Code | Meaning |
|---|---|---|
| 400 | `unsupported`, `bad_path`, `bad_request`, `placeholder_smuggling`, `ambiguous_placeholder` | The request is not acceptable |
| 401 | `missing_placeholder`, `unknown_placeholder`, `expired` | |
| 403 | `browser_origin`, `revoked`, `wrong_process` | |
| 404 | `no_route` | No such key name |
| 421 | `bad_host` | Not addressed to this computer |
| 423 | `locked` | Unlock 1Key |
| 429 | `limit_reached` | Limits of `1key exec` |
| 502 | `bad_upstream`, `upstream_redirect`, `upstream_encoding` | The provider or the saved address |
| 503 | `unavailable` | Run `1key doctor` |

If the provider breaks off in the middle of an answer, 1Key closes the connection, so
that the program sees an error and not a short answer, and the log says
`answer_broke_off`.

## The control endpoints (`http://127.0.0.1:<random>/api/...`)

Internal, between the parts of the same version of 1Key; not stable. Who may call what:

| Caller | Proves itself by | May |
|---|---|---|
| `1key mcp` | Control token and its process | `agent/connect`, `items`, `request`, `signin`, `page`, `project`, `end` |
| `1key exec --ask` | The same, and it must be 1Key's own program file | `agent/run`, once the user has allowed the project |
| Commands | Control token | Read status and names, lock, expire, ask |
| Commands with the passphrase | Sealed channel (SECURITY, 1K-25) | Also add, replace, remove, import |
| Dashboard | Session cookie, CSRF header, sealed with a key per page | The same |
| 1Key window | Private pipe | Also allow agents, backups, codes, passphrase, settings, connect agents |

Errors: 400 not valid, 401 wrong passphrase, 403 not allowed, 404 unknown, 409 the
name exists, 423 locked, 429 too many attempts, 500 internal.
