# Testing

## Run them

| What | Command | Time here |
|---|---|---|
| Everything for a change | `powershell -ExecutionPolicy Bypass -File scripts/check.ps1` or `sh scripts/check.sh` | 10 minutes and more |
| One package, split up | `sh scripts/test-split.sh ./internal/onekey 5` | about 1 minute |
| The real program from start to end | `go test -tags onekey_e2e ./cmd/1key` | about 2 minutes |
| The Linux menu, in a real terminal (also on Windows) | `go test -tags onekey_e2e ./cmd/1key -run TestMenuInTerminal` | half a minute |
| Everything on real Linux, x64 and ARM64 | `.github/workflows/linux.yml` runs it on GitHub after a push | |
| Data races (needs a C compiler) | `CGO_ENABLED=1 go test -race ./internal/gateway ./internal/onekey` | several minutes |
| One fuzz test | `go test ./internal/gateway -run '^$' -fuzz '^FuzzMultiScrub$' -fuzztime 30s` | |
| Known vulnerabilities (needs the internet) | `govulncheck ./cmd/1key` | seconds |

Avoid heavy work beside the browser tests: they start real browsers. Close nothing
by hand while they run.

No test uses a real key, a real account or a real provider. The pretended provider
is `internal/mockupstream`; `TestReleaseBinaryHasNoTestHooks` checks that it is not
in a release.

## What is where

| Package | Tests |
|---|---|
| `cmd/1key` | The built program: first start, agents over MCP, the window, backup, a killed program, silence on the network |
| `internal/onekey` | Permission, sessions, sealed channel, cleaning, projects, backup, passphrase, control endpoints |
| `internal/gateway` | Refusals, destination, removing the key from answers |
| `internal/browser`, `frame` | Sign-in forms, password stand-in, closed processes, the window's frame |
| `internal/vault`, `keyprovider`, `audit`, `store` | Encryption, tampering, damage, crash |
| `internal/redaction`, `logx`, `canary` | Secrets in messages |
| `internal/archtest`, `egress` | Rules for the code and the documents |
| `internal/tui`, `ptytest` | The menu in the terminal; the pretended terminal that its test looks at |

`cmd/1key`'s tests with the tag also count as the check of the user interface: they
click through the real page in a real browser.

`TestSessionInTheRealWindow` in `internal/onekey` does the same without building the
program. With `ONEKEY_TEST_PICTURES=<folder>` it also saves pictures of the windows.

If Windows Defender removes the test program ("contains a virus or potentially unwanted
software"), see [FINAL_REVIEW.md](FINAL_REVIEW.md). Do not switch Defender off for it.

## Skipped here

| Test | Why |
|---|---|
| `TestRecordScreens` | Not a test: makes the Linux pictures for the website |
| `TestExecAgentHelper`, `TestKilledChild`, `TestRunKeyChildHelper` | Not tests: programs that other tests start |
| `TestSymlinkedDatabaseFileRefused`, `TestSymlinkedLockFileRefused`, `TestOpenResolvesSymlinkedDirectory`, `TestT048OpenRefusesSymlinkedWALFile` and two parts of others | Making links needs a right that this Windows user does not have |

## Never run

* Anything on macOS. On Linux: see the state in [LINUX.md](LINUX.md). The menu itself is tested on Windows.
* A real API key, or more than one real website account. The owner should do that first.
* A real power cut; a week of continuous use; a computer with little memory.
* A check by an outside security expert.

The results for this release are in [FINAL_REVIEW.md](FINAL_REVIEW.md).
