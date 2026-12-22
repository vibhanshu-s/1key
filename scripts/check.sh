#!/bin/sh
# 1Key check script:
# verify the minimum stable Go toolchain, then build, vet and test the module
# offline with CGO disabled and -trimpath, then cross-build all packages,
# build the cmd/1key binary, run go vet, and compile test binaries (go test -c)
# for the required GOOS/GOARCH compile-only matrix. Cross-platform checks only
# compile code; they do NOT run tests on other operating systems.
# Never downloads a toolchain.
set -eu

MIN_GO_VERSION="1.27.5"
# Required compile-only GOOS/GOARCH matrix (must match scripts/check.ps1 and
# internal/archtest/cross_platform_check_test.go).
CROSS_TARGETS="windows/amd64 linux/amd64 linux/arm64 darwin/amd64 darwin/arm64"
# Per-command wall-clock bound in seconds for cross-platform go invocations.
CROSS_TIMEOUT_SECONDS="${CROSS_CHECK_TIMEOUT_SECONDS:-300}"

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo_root"

export CGO_ENABLED=0
export GOTOOLCHAIN=local
export GOPROXY=off

fail_min_go() {
    echo "FAILED: Go ${MIN_GO_VERSION}+ stable release is required (found ${1:-unknown}); pre-release toolchains are not accepted; install Go ${MIN_GO_VERSION} or newer and keep GOTOOLCHAIN=local" >&2
    exit 1
}

echo "== go version =="
if ! go_version_output=$(go version 2>&1); then
    printf '%s\n' "$go_version_output" >&2
    echo "FAILED: Go ${MIN_GO_VERSION}+ stable release is required, but 'go version' could not be run" >&2
    exit 1
fi
printf '%s\n' "$go_version_output"

# Expected stable form: "go version go1.27.5 windows/amd64" (platform may vary).
# Pre-release/devel suffixes (rc, beta, devel, ...) are rejected.
set -- $go_version_output
if [ "$#" -lt 3 ] || [ "$1" != "go" ] || [ "$2" != "version" ]; then
    fail_min_go "$go_version_output"
fi
go_version_full=$3
case "$go_version_full" in
    go1.*) ;;
    *) fail_min_go "$go_version_full" ;;
esac

old_ifs=$IFS
IFS=.
# shellcheck disable=SC2086
set -- $go_version_full
IFS=$old_ifs
if [ "$#" -ne 3 ]; then
    fail_min_go "$go_version_full"
fi
go_major=${1#go}
go_minor=$2
go_patch=$3
case "${go_major}${go_minor}${go_patch}" in
    ''|*[!0-9]*) fail_min_go "$go_version_full" ;;
esac

go_version_ok=1
if [ "$go_major" -lt 1 ]; then
    go_version_ok=0
elif [ "$go_major" -eq 1 ]; then
    if [ "$go_minor" -lt 27 ]; then
        go_version_ok=0
    elif [ "$go_minor" -eq 27 ] && [ "$go_patch" -lt 5 ]; then
        go_version_ok=0
    fi
fi
if [ "$go_version_ok" -ne 1 ]; then
    fail_min_go "$go_version_full"
fi

case "$CROSS_TIMEOUT_SECONDS" in
    ''|*[!0-9]*) echo "FAILED: CROSS_CHECK_TIMEOUT_SECONDS must be a positive integer (got '$CROSS_TIMEOUT_SECONDS')" >&2; exit 1 ;;
esac
if [ "$CROSS_TIMEOUT_SECONDS" -le 0 ]; then
    echo "FAILED: CROSS_CHECK_TIMEOUT_SECONDS must be a positive integer (got '$CROSS_TIMEOUT_SECONDS')" >&2
    exit 1
fi

echo "== go build -trimpath ./... =="
go build -trimpath ./...

echo "== go vet ./... =="
go vet ./...

echo "== go test -trimpath ./... =="
go test -trimpath ./...

# run_bounded <seconds> <command...>
# Portable wall-clock bound: GNU timeout (with a forced-kill grace period) when
# available, otherwise a POSIX shell watchdog that sends TERM then KILL.
run_bounded() {
    _bounded_seconds=$1
    shift
    if command -v timeout >/dev/null 2>&1 && timeout --version >/dev/null 2>&1; then
        timeout -k 5 "$_bounded_seconds" "$@"
        return $?
    fi
    "$@" &
    _bounded_pid=$!
    (
        sleep "$_bounded_seconds"
        kill -TERM "$_bounded_pid" 2>/dev/null || exit 0
        sleep 5
        kill -KILL "$_bounded_pid" 2>/dev/null || true
    ) &
    _watchdog_pid=$!
    set +e
    wait "$_bounded_pid"
    _bounded_status=$?
    set -e
    kill "$_watchdog_pid" 2>/dev/null || true
    wait "$_watchdog_pid" 2>/dev/null || true
    if [ "$_bounded_status" -eq 143 ] || [ "$_bounded_status" -eq 137 ]; then
        return 124
    fi
    return "$_bounded_status"
}

# run_cross_step <description> <command...>
run_cross_step() {
    _step_description=$1
    shift
    _step_status=0
    run_bounded "$CROSS_TIMEOUT_SECONDS" "$@" || _step_status=$?
    if [ "$_step_status" -ne 0 ]; then
        if [ "$_step_status" -eq 124 ] || [ "$_step_status" -eq 137 ]; then
            echo "FAILED: ${_step_description} timed out after ${CROSS_TIMEOUT_SECONDS}s (exit ${_step_status})" >&2
        else
            echo "FAILED: ${_step_description} (exit ${_step_status})" >&2
        fi
        return "$_step_status"
    fi
    return 0
}

echo "== cross-platform compile matrix: $CROSS_TARGETS =="
umask 077
if ! cross_tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/1api-crosscheck.XXXXXX"); then
    echo "FAILED: could not create a temporary directory for cross-platform artifacts" >&2
    exit 1
fi
cleanup_cross_tmp() {
    if [ -n "${cross_tmp_dir:-}" ] && [ -d "$cross_tmp_dir" ]; then
        rm -rf "$cross_tmp_dir" || true
    fi
}
trap cleanup_cross_tmp EXIT HUP INT TERM

export GOFLAGS=
export GOWORK=off

cross_target_count=0
cross_binary_count=0
cross_test_binary_count=0

for target in $CROSS_TARGETS; do
    goos=${target%/*}
    goarch=${target#*/}
    export GOOS="$goos"
    export GOARCH="$goarch"
    target_dir="$cross_tmp_dir/$goos-$goarch"
    mkdir -p "$target_dir"
    cross_target_count=$((cross_target_count + 1))

    echo "== cross $target: go build -trimpath ./... =="
    if ! run_cross_step "cross build for $target" go build -trimpath ./...; then
        exit 1
    fi

    bin_name="1key"
    if [ "$goos" = "windows" ]; then
        bin_name="1key.exe"
    fi
    bin_out="$target_dir/$bin_name"
    echo "== cross $target: go build -trimpath -o <tmp> ./cmd/1key =="
    if ! run_cross_step "cross binary build for $target" go build -trimpath -o "$bin_out" ./cmd/1key; then
        exit 1
    fi
    if [ ! -s "$bin_out" ]; then
        echo "FAILED: cross binary build for $target produced no non-empty artifact" >&2
        exit 1
    fi
    cross_binary_count=$((cross_binary_count + 1))

    echo "== cross $target: go vet ./... =="
    if ! run_cross_step "cross vet for $target" go vet ./...; then
        exit 1
    fi

    echo "== cross $target: go list packages with tests =="
    if ! pkg_list=$(run_cross_step "cross test-package discovery for $target" go list -f '{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}}{{end}}' ./...); then
        exit 1
    fi
    pkg_list=$(printf '%s\n' "$pkg_list" | tr -d '\r')
    target_test_count=0
    for pkg in $pkg_list; do
        [ -n "$pkg" ] || continue
        safe_pkg=$(printf '%s' "$pkg" | tr '/.' '__')
        test_out="$target_dir/$safe_pkg.test"
        echo "== cross $target: go test -c -o <tmp> $pkg =="
        if ! run_cross_step "cross test compile for $target package $pkg" go test -c -o "$test_out" "$pkg"; then
            exit 1
        fi
        if [ ! -s "$test_out" ]; then
            echo "FAILED: cross test compile for $target package $pkg produced no non-empty test binary" >&2
            exit 1
        fi
        target_test_count=$((target_test_count + 1))
        cross_test_binary_count=$((cross_test_binary_count + 1))
    done
    if [ "$target_test_count" -eq 0 ]; then
        echo "FAILED: cross test compile for $target found no packages with test files (vacuous check)" >&2
        exit 1
    fi
done

echo "== cross-platform compile checks passed: $cross_target_count targets, $cross_binary_count binaries, $cross_test_binary_count test binaries (CGO_ENABLED=0, -trimpath) =="
echo "== all checks passed: build, vet, test, cross-build/test-compile (CGO_ENABLED=0, -trimpath) =="
