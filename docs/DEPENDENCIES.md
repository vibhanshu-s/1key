# Dependencies

Three direct ones, unchanged by the clean-up; versions and checksums are in
[SBOM.md](SBOM.md).

| Module | For | Why not without it |
|---|---|---|
| `modernc.org/sqlite` | The datastore | A tested database with crash safety, without a C compiler |
| `golang.org/x/crypto` | Argon2id | Not in Go's standard library; not something to write oneself |
| `golang.org/x/sys` | Windows calls | Permissions, jobs, process and window functions |

AES-GCM, Ed25519, HKDF, HPKE (X25519 with ML-KEM-768), TLS and HTTP come from Go's
standard library. The other modules in `go.mod` are needed by SQLite.

Not Go modules: the font Source Sans 3 (`internal/onekey/ui`, `website/src/fonts`,
SIL Open Font License, text beside it), and on the user's computer Chrome, Edge or
Brave. The window and the website load nothing from other sites.

Removed: none. All three were in use.

Before an update: read the changes, run `go mod tidy` and `go mod verify`, change
SBOM.md and README.md (a test compares them), and run all tests.
`govulncheck ./cmd/1key` looks up known vulnerabilities; it needs the internet.
