# SBOM: pinned dependencies

What 1Key is built from. The program is built offline with `CGO_ENABLED=0` and `-trimpath`.
Toolchain: Go 1.27.5 (`toolchain go1.27.5`; language minimum `go 1.27.1`;
both pinned in `go.mod`).

## Toolchain

| Component | Version | Note |
|---|---|---|
| Go | 1.27.5 | Pinned in `go.mod` (`toolchain go1.27.5`; language minimum `go 1.27.1`) |

## Direct external module pins (go.mod require)

| Module | Version | Recorded checksum (go.sum `h1:`) | Note |
|---|---|---|---|
| `golang.org/x/crypto` | `v0.62.0` | `h1:fnfBGeDTM7ALeYoo88VbAksoKfWscObCOiUvImAbwZo=` | Argon2id, which turns the passphrase into a key |
| `golang.org/x/sys` | `v0.51.0` | `h1:GiQbI5SIsPK6ijvHbEJTccHfVpu1NeUOzk2I0ojkU/s=` | Windows calls: file permissions, processes, windows |
| `modernc.org/sqlite` | `v1.64.0` | `h1:xCoLcRc2g33gLkmaRrcsJLitr4TRMQGGb3H4HYs3mbM=` | Pure-Go SQLite driver; bundles SQLite 3.54.1 (>= 3.51.3 required) |

Explicit `go.sum` exact hash verification lines (all required; verified):

```text
golang.org/x/crypto v0.62.0 h1:fnfBGeDTM7ALeYoo88VbAksoKfWscObCOiUvImAbwZo=
golang.org/x/sys v0.51.0 h1:GiQbI5SIsPK6ijvHbEJTccHfVpu1NeUOzk2I0ojkU/s=
modernc.org/sqlite v1.64.0 h1:xCoLcRc2g33gLkmaRrcsJLitr4TRMQGGb3H4HYs3mbM=
modernc.org/libc v1.80.1 h1:ejn7HtTV3GknNKbklqWQ1nvUrfX8mTxs1D+xp/JQwy4=
```

Module go.mod checksums recorded in `go.sum`:

```text
golang.org/x/crypto v0.62.0/go.mod h1:qywgRrkk8CUzHAezvsBJWGQjrBXHTAgebh8POubonFg=
modernc.org/sqlite v1.64.0/go.mod h1:Jzjh1mt4s0HuQ0KvtB1LIuHiGRmU2D5pgj8dUhW7/SE=
modernc.org/libc v1.80.1/go.mod h1:pvo25Rs3OJEbDqhUV9jdEGevxeLJrJeDmNid/AcQV1g=
```

## Transitive modules selected in go.mod (build-selected indirect)

The following indirect modules are recorded in `go.mod` and compiled/selected
for the 1Key binary:

- `github.com/dustin/go-humanize v1.1.0`
- `github.com/google/uuid v1.6.0`
- `github.com/mattn/go-isatty v0.0.24`
- `github.com/ncruces/go-strftime v1.1.0`
- `github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec`
- `modernc.org/libc v1.80.1`
- `modernc.org/mathutil v1.7.1`
- `modernc.org/memory v1.12.1`

## Additional module-graph entries in go.sum (not selected in go.mod)

`go mod tidy` records checksums for the remaining modules in the module graph
(including test/tooling requirements of `modernc.org/sqlite`, notably
`github.com/google/pprof` and `modernc.org/fileutil`). These appear in
`go.sum` but are not in `go.mod`'s build-selected require set:

- `github.com/google/pprof v0.0.0-20261016150608-1facf8f91b50`
- `github.com/hashicorp/golang-lru/v2 v2.0.7`
- `golang.org/x/mod v0.42.0`
- `golang.org/x/sync v0.24.0`
- `golang.org/x/tools v0.52.0`
- `modernc.org/cc/v4 v4.30.6-0.20261101114202-1b9d1a076f6b`
- `modernc.org/ccgo/v4 v4.38.1`
- `modernc.org/fileutil v1.4.0`
- `modernc.org/gc/v2 v2.6.5`
- `modernc.org/gc/v3 v3.2.0`
- `modernc.org/goabi0 v0.2.0`
- `modernc.org/opt v0.2.0`
- `modernc.org/sortutil v1.2.1`
- `modernc.org/strutil v1.2.1`
- `modernc.org/token v1.1.0`

The complete selected set and checksums are recorded in `go.sum`.

## Runtime verification

The store verifies the compiled `sqlite_version()` at runtime (minimum 3.51.3)
and tests assert that the build-info module versions for `modernc.org/sqlite`
and `modernc.org/libc` match the pins above
(`TestPinnedDependencyVersionsMatchBuildInfo`).
`TestSBOMAndREADMEDriftAgainstGoModAndGoSum` parses `go.mod` and `go.sum` with
the standard library and fails when this SBOM or `README.md` drifts from the
pinned toolchain, direct/indirect modules, recorded checksums or SQLite/libc
pins.
