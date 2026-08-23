#!/usr/bin/env bash
# fuzz.sh runs one Go fuzz target and distinguishes real findings from the
# known toolchain flake where reaching -fuzztime while a worker is still
# executing an input makes `go test` fail with "context deadline exceeded"
# even though no crash was found (golang/go#72088, golang/go#72104).
#
# A real finding always writes a reproducer ("Failing input written to
# testdata/fuzz/<Target>/...") and still fails the run. Every other failure
# (seed corpus failure, compile error, panic) also still fails the run.
# Only deadline-exceeded-without-reproducer is treated as success.
#
# Usage: GO=go FUZZTIME=5m scripts/fuzz.sh <package> <FuzzTarget>
set -u -o pipefail

GO="${GO:-go}"
FUZZTIME="${FUZZTIME:-30s}"
PKG="$1"
TARGET="$2"

OUT="$(mktemp)"
trap 'rm -f "$OUT"' EXIT

"$GO" test -run=NONE -fuzz="^${TARGET}\$" -fuzztime="$FUZZTIME" "$PKG" 2>&1 | tee "$OUT"
STATUS=$?

if [ "$STATUS" -eq 0 ]; then
    exit 0
fi

if grep -q "Failing input written to" "$OUT"; then
    echo "fuzz: ${TARGET} found a reproducer, failing" >&2
    exit "$STATUS"
fi

if grep -q "context deadline exceeded" "$OUT"; then
    echo "fuzz: ${TARGET} hit the -fuzztime deadline race without a reproducer (golang/go#72088), treating as pass" >&2
    exit 0
fi

exit "$STATUS"
