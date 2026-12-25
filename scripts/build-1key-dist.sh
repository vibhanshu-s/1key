#!/bin/sh
# Reproducible 1Key release build (local only; never publishes anything).
# Builds cmd/1key for Windows and Linux with CGO disabled, -trimpath, no VCS stamping and
# an empty build id, builds it twice to prove the output is byte-for-byte
# reproducible, then writes dist/SHA256SUMS and dist/SBOM.txt (the modules in
# the program, from `go version -m`). Release binaries never include the onekey_e2e
# test hooks.
set -eu

VERSION="v0.1.6"
TARGETS="windows/amd64 linux/amd64 linux/arm64"
OUT=${1:-dist} # the folder to make; what is in it is deleted

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo_root"
export CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off GOFLAGS=-mod=readonly

# Without the key for updates (docs/MAINTENANCE.md) whoever installs this
# version could never be offered a later one.
if grep -q 'UpdateKey = ""' internal/onekey/updatekey.go; then
    [ "${TRIAL:-}" = 1 ] || { echo "FAILED: no key for updates in internal/onekey/updatekey.go. For a trial build that cannot update itself: TRIAL=1" >&2; exit 1; }
    VERSION="$VERSION-trial"
fi

rm -rf "$OUT" "$OUT.verify"
mkdir -p "$OUT" "$OUT.verify"
for t in $TARGETS; do
    os=${t%/*}; arch=${t#*/}
    name="1key-${VERSION}-${os}-${arch}"
    [ "$os" = windows ] && name="${name}.exe"
    for out in "$OUT" "$OUT.verify"; do
        GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o "$out/$name" ./cmd/1key
        # The hooks for tests must never be in a release.
        if grep -q ONEKEY_E2E_ "$out/$name"; then echo "FAILED: $name has test hooks" >&2; exit 1; fi
    done
    if ! cmp -s "$OUT/$name" "$OUT.verify/$name"; then
        echo "FAILED: $name is not reproducible (two builds differ)" >&2
        exit 1
    fi
    echo "built $name (reproducible)"
done
rm -rf "$OUT.verify"

cd "$OUT"
if command -v sha256sum >/dev/null 2>&1; then
    sha256sum 1key-* > SHA256SUMS
else
    shasum -a 256 1key-* > SHA256SUMS
fi
{
    echo "# 1Key ${VERSION} SBOM (linked modules per binary, from 'go version -m')"
    echo "# Generated $(date -u +%Y-%m-%dT%H:%M:%SZ); toolchain: $(go env GOVERSION)"
    for f in 1key-*; do echo; go version -m "$f"; done
} > SBOM.txt
cd "$repo_root"
cp LICENSE THIRD_PARTY_LICENSES.txt "$OUT/"
echo "$OUT/ ready:"
cat "$OUT/SHA256SUMS"
