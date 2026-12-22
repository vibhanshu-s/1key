#!/bin/sh
# Runs every test of one package, split over several processes:
#   scripts/test-split.sh <package> <parts> [go test flags]
# Each test runs exactly once. Fails if any part fails or a test is missed.
set -u
pkg=$1 parts=$2; shift 2
dir=$(mktemp -d) || exit 1
trap 'rm -rf "$dir"' EXIT
go test "$@" -c -o "$dir/t.exe" "$pkg" || exit 1
cd "$(go list -f '{{.Dir}}' "$pkg")" || exit 1
"$dir/t.exe" -test.list '.*' | tr -d '\r' | grep -E '^(Test|Fuzz|Example)' >"$dir/all"
i=0
while [ $i -lt "$parts" ]; do
    want=$(awk -v n="$parts" -v i=$i 'NR%n==i' "$dir/all" | paste -sd'|' -)
    if [ -n "$want" ]; then
        ( "$dir/t.exe" -test.v -test.timeout 10m -test.run "^($want)\$" >"$dir/$i.log" 2>&1; echo $? >"$dir/$i.code" ) &
    fi
    i=$((i + 1))
done
wait
bad=0
for c in "$dir"/*.code; do
    [ "$(cat "$c")" = 0 ] || { bad=1; grep -vE '^(=== |--- PASS|    --- PASS)' "${c%.code}.log" | tail -60; }
done
ran=$(cat "$dir"/*.log | grep -cE '^--- (PASS|FAIL|SKIP): ')
skipped=$(cat "$dir"/*.log | grep -cE '^--- SKIP: ')
all=$(wc -l <"$dir/all" | tr -d ' ')
echo "$pkg: $ran of $all tests ran in $parts parts ($skipped skipped)"
[ "$ran" = "$all" ] || bad=1
exit $bad
