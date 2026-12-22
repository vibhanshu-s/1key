# What the clean-up changed

This code was made from the 1Key work tree of 2026-12-22. The behaviour, the stored
data, the window and the website are meant to be the same, apart from the repairs in
[BUG_REPORT.md](BUG_REPORT.md).

| | Before | After |
|---|---|---|
| Files | 479 | about 370 |
| Go lines in the program and its tools | 42,773 | 30,176 |
| Go lines of tests | 53,871 | 37,774 |
| Direct dependencies | 3 | 3 |

The numbers include comments. Tests went away only together with the code they
tested; none was removed because it failed.

## Removed

| What | Why |
|---|---|
| `cmd/1api` | The program of an older, different product |
| `internal/adminapi`, `adapters`, `policy`, `safeguard`, `leakscan` | Parts of that product, most of them only a placeholder |
| `cmd/1key-chiptest` | A one-time experiment |
| In `internal/audit`: anchors, export, key rotation run, root recovery | Never reached from 1Key. Signing, chaining, checking and wrapping are unchanged |
| In `internal/store`: rebuilding the check file by hand, unused helpers | Never called |
| `internal/gateway/handler.go` | Placeholder page of the old product |
| `packaging/npm`, its script | Linux is not released |
| `website/site` | Built from `website/src` |
| Old reports, review logs, notes for assistants | Not about the code as it is |
| Unused constants, errors and functions | Found with `deadcode`, checked one by one |

## Rewritten

Little, on purpose: code that works and is tested was left alone.

| File | Why |
|---|---|
| `internal/browser/shield_windows.go`, end of `browser.go` | Repairs 3, 4 |
| `internal/gateway/proxy.go`: copying of answers | Repair 2 |
| `internal/onekey/app_api.go`, `control.go`: how a call gets the service | Repair 5 |
| `internal/onekey/project.go`: undo | Repair 6 |
| `cmd/1key/mcp.go`: reading | Repair 8 |
| Comments and `doc.go` files | Said "1API", task numbers, or the unbuilt. Program code was compared token by token before and after this step: identical |
| The documents | Described the older product |

## Brought together

| Was | Is |
|---|---|
| Two different checks for a pasted placeholder | One, for adding and replacing |
| Fetching the service in many places per call | Once per call |
| Undo steps with their own error handling | One `undo` that reports |
| Two ways to encode a rotation entry | One, in the test that needs it |

## Kept although it looks superfluous

| What | Why |
|---|---|
| Checks made at two borders | Defence in depth |
| `store.Migrate` | The tested way to change the database later |
| Linux and macOS code | Builds, costs little, keeps the borders clean |
| Labels and names with "1API" | Part of the stored data |
| A few small helpers in `internal/redaction` and `logx` that only tests use | Removing them would have meant rewriting security tests |
| `.tile.software` twice in the window's styles, similar selection code in the page | Harmless; not worth touching the finished look |

## Where things went

A file not named here has the same path and name as before.

| Before | After |
|---|---|
| `internal/audit/envelope.go` | Encoding for the test in `rotation_encode_test.go`; the rest removed |
| `internal/audit/key_state.go`, `anchor*.go`, `anchored_verifier.go`, `export*.go`, `lineage_*.go` | Removed; what 1Key uses of the trust checks is in the remaining files, tested by `trust_test.go`, `wrapped_root_strict_test.go` |
| `cmd/1api/*`, `internal/{adminapi,adapters,policy,safeguard,leakscan}` | Removed |
| `docs/SCORECARD.md`, `REVIEW_*.md`, `AUDIT_FINDINGS.md`, `BUGS_AND_VULNERABILITIES.md` | `FINAL_REVIEW.md`, `BUG_REPORT.md`, `SECURITY.md` |
| `docs/PHASE1_TEST_REPORT.md` | `TESTING.md` |
| `docs/NATIVE_UI.md`, `WINDOW_HARDENING.md`, `POLICY.md`, `HANDOFF_1KEY.md`, `T040_*` | `ARCHITECTURE.md`, `SECURITY.md`, `MAINTENANCE.md` |
| `scripts/quick-1key.sh` | `scripts/check.sh`, `check.ps1` |

New files: `cmd/1key/mcp_test.go`, `internal/browser/close_windows_test.go`,
`internal/gateway/broken_answer_test.go`, `internal/onekey/regression_test.go`,
`internal/audit/{rotation_encode,trust,wrapped_root_strict}_test.go`, and documents.

## The look

| | Compared with before |
|---|---|
| Window page (`internal/onekey/ui`) | Same files; only comments differ |
| Title bar | Corrected colours (repair 7) |
| Website | Same pages; download and source links, see CHANGELOG |
