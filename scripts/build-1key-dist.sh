#!/bin/sh
# Reproducible 1Key release build (local only; never publishes anything).
# Builds cmd/1key for Windows with CGO disabled, -trimpath, no VCS stamping and
# an empty build id, builds it twice to prove the output is byte-for-byte
# reproducible, then writes dist/SHA256SUMS and dist/SBOM.txt (the modules in
# the program, from `go version -m`). Release binaries never include the onekey_e2e
# test hooks.
set -eu

VERSION="v0.1.3"
TARGETS="windows/amd64"

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo_root"
export CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off GOFLAGS=-mod=readonly

rm -rf dist dist.verify
mkdir -p dist dist.verify
for t in $TARGETS; do
    os=${t%/*}; arch=${t#*/}
    name="1key-${VERSION}-${os}-${arch}"
    [ "$os" = windows ] && name="${name}.exe"
    for out in dist dist.verify; do
        GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o "$out/$name" ./cmd/1key
    done
    if ! cmp -s "dist/$name" "dist.verify/$name"; then
        echo "FAILED: $name is not reproducible (two builds differ)" >&2
        exit 1
    fi
    echo "built $name (reproducible)"
done
rm -rf dist.verify

cd dist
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
cd ..
cp LICENSE THIRD_PARTY_LICENSES.txt dist/
echo "dist/ ready:"
cat dist/SHA256SUMS
