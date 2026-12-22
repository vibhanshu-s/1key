# Checks for other systems

1Key is developed and tested on Windows x64. `scripts/check.sh` and
`scripts/check.ps1` also build it for other systems, so that a mistake in code
for one of them is seen early. This is **compile-only**: no test runs there.

## Compile-only target matrix

Both `scripts/check.sh` and `scripts/check.ps1` run the host build, vet and
test first, then the same five-target compile matrix with
`CGO_ENABLED=0`, `GOTOOLCHAIN=local`, `GOPROXY=off`, `GOFLAGS=` and
`GOWORK=off`, `-trimpath`, and an artifact directory under the OS temporary
directory (`1api-crosscheck-*`, removed on success and failure):

| Target | `go build -trimpath ./...` | `go build -trimpath -o <tmp>/1key[.exe] ./cmd/1key` | `go vet ./...` | `go test -c -o <tmp>/<pkg>.test <pkg>` |
|---|---|---|---|---|
| `windows/amd64` | yes | yes (non-empty checked) | yes | every package with test files (non-empty checked) |
| `linux/amd64` | yes | yes (non-empty checked) | yes | every package with test files (non-empty checked) |
| `linux/arm64` | yes | yes (non-empty checked) | yes | every package with test files (non-empty checked) |
| `darwin/amd64` | yes | yes (non-empty checked) | yes | every package with test files (non-empty checked) |
| `darwin/arm64` | yes | yes (non-empty checked) | yes | every package with test files (non-empty checked) |

Details:

- Packages with tests are discovered per target with
  `go list -f '{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}}{{end}}' ./...`,
  so only packages that actually have test files in that build context are
  compiled with `go test -c`.
- Every go invocation is bounded per command by
  `CROSS_CHECK_TIMEOUT_SECONDS` (default `300` seconds; positive integer
  required). `scripts/check.sh` uses GNU `timeout -k 5` when available and a
  POSIX shell watchdog (TERM then KILL) otherwise; `scripts/check.ps1` uses
  .NET `Process.WaitForExit(ms)` and kills the process on expiry. A timeout
  fails the check with exit code 124 and a `FAILED: ... timed out` message.
- Any non-zero exit from `go build`, `go vet`, `go list` or `go test -c` fails
  the check with a target/package-specific `FAILED:` message (fail-fast).
- A zero-byte or missing binary/test artifact fails the check even if `go`
  exited 0; an empty test-package list fails as a vacuous check.
- Temporary artifacts are removed in a `trap`/`finally` on both success and
  failure.

## Automated contract tests

`internal/archtest/cross_platform_check_test.go` verifies the contract:

- `TestCrossPlatformScriptsDeclareRequiredTargetMatrix` parses the target
  declarations from both scripts and requires the exact five targets.
- `TestCheckShCrossPlatformContract` runs `scripts/check.sh` with a fake `go`
  shim and asserts the full per-target invocation matrix (build all packages,
  build `cmd/1key` binary, `go vet`, test-package discovery, `go test -c -o`
  per test package) with `CGO_ENABLED=0`, `GOTOOLCHAIN=local`, `GOPROXY=off`,
  target `GOOS`/`GOARCH`, unique artifact paths outside the repository, and
  removal of artifacts and their temporary directories after the script ends.
- `TestCheckShCrossPlatformFailureContract` injects build/vet/test-compile
  failures, empty and missing artifacts, an empty test-package list, and a
  hanging command (`CROSS_CHECK_TIMEOUT_SECONDS=1`). It asserts non-zero exit,
  `FAILED:` reasons, fail-fast target ordering, timeout enforcement, and temp
  cleanup.
- `TestCheckPs1CrossPlatformContract` compiles a fake `go` helper
  (no real build work) and runs `scripts/check.ps1` under PowerShell to assert
  the same success matrix, build-failure propagation, empty-test-binary
  rejection, and timeout enforcement/cleanup. If no PowerShell interpreter is
  present the test performs a loud skip.

Passing contract tests with a fake `go` prove the script wiring, failure
propagation, non-vacuous artifact checks and cleanup; they do not substitute
for actually compiling for each target.

## Honest limits — what is NOT RUN

- **Cross-compiled binaries and test binaries are NOT executed.** No Linux or
  macOS runtime tests were run on this Windows host.
- **Linux OFD locking is NOT RUN**, and no
  Linux `flock`/OFD runtime behavior is claimed from compilation.
- **Unix file permission tests are NOT RUN.** `internal/store`
  `TestInsecureDataDirectoryPermissionsRejected` / `TestOwnerOnlyDataDirectoryAllowed`
  (`perms_unix_test.go`) and Unix-only audit key/anchor permission checks are
  compiled for Linux/macOS targets but not executed; Windows ACL behavior
  is tested separately (docs/SECURITY.md, 1K-20).
- **macOS `statfs`, Linux `/proc/self/mountinfo` parsing at runtime, and
  platform observer code** are compiled only on this host.
- `go vet` runs per target `GOOS`/`GOARCH` but is static analysis, not runtime
  proof; it does not replace platform execution.
- `scripts/check.ps1` under `pwsh` is **NOT RUN** (not installed here); the
  Windows PowerShell fallback passed.
- Real test runs on Linux and macOS are needed before 1Key can be offered there.
