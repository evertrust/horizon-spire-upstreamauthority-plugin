#!/usr/bin/env bash
# third-party-licenses.sh collects what the licences of the modules linked into
# the release binary require us to ship with it, and keeps NOTICE in step.
#
# - _build/THIRD_PARTY_LICENSES: the licence files of every linked module, the
#   NOTICE files the Apache-2.0 ones ship, the source of the MPL-2.0 ones (all
#   from go-licenses), and the Go toolchain's own LICENSE, since the standard
#   library and runtime are linked in too. goreleaser puts the directory in
#   every release archive.
# - NOTICE: the Evertrust header below, then the NOTICE file of each linked
#   module that ships one, verbatim, as the Apache License 2.0 section 4(d)
#   asks of a redistribution.
#
# go-licenses also fails the run on a licence it cannot identify or one we do
# not accept in a binary we redistribute (forbidden or restricted: GPL, LGPL,
# AGPL and the like). MPL-2.0 is accepted: its source ships in the archive.
#
# The module set is read for linux/amd64. The release also builds linux/arm64,
# which links the same modules.
#
# Usage: scripts/third-party-licenses.sh write   collect, rewrite NOTICE
#        scripts/third-party-licenses.sh check   collect, fail if NOTICE is stale
set -euo pipefail

MODE="${1:-}"
case "$MODE" in
    write | check) ;;
    *)
        echo "usage: $0 write|check" >&2
        exit 2
        ;;
esac

MAIN=./cmd/horizon-spire-upstreamauthority-plugin
SELF=github.com/evertrust/horizon-spire-upstreamauthority-plugin
# The leading underscore keeps the go tool, and so vet, golangci-lint, gosec and
# the tests, out of the directory: it holds the Go source of the MPL-2.0
# modules, which `./...` would otherwise pick up.
OUT=_build/THIRD_PARTY_LICENSES
GENERATED_NOTICE=_build/NOTICE

export GOOS=linux GOARCH=amd64
export LC_ALL=C

go-licenses check "$MAIN" --ignore "$SELF" --disallowed_types=forbidden,restricted,unknown
go-licenses save "$MAIN" --ignore "$SELF" --save_path="$OUT" --force
mkdir -p "$OUT/go"
cp "$(go env GOROOT)/LICENSE" "$OUT/go/LICENSE"

{
    cat <<'EOF'
Horizon SPIRE UpstreamAuthority Plugin
Copyright 2026 Evertrust SAS

This product includes software developed by Evertrust SAS (https://www.evertrust.io/).

The release archives carry, in THIRD_PARTY_LICENSES, the licence of every
module linked into the binary, including the Go standard library, and the
source code of the modules under the Mozilla Public License 2.0. The linked
modules below ship a NOTICE file, reproduced verbatim.
EOF
    find "$OUT" -type f -iname 'NOTICE*' | sort | while read -r notice; do
        printf '\n================================================================================\n'
        printf '%s\n' "$(dirname "${notice#"$OUT"/}")"
        printf '================================================================================\n\n'
        cat "$notice"
        # Every section ends with exactly one newline, whatever the source has.
        [ -z "$(tail -c 1 "$notice")" ] || printf '\n'
    done
} >"$GENERATED_NOTICE"

if [ "$MODE" = write ]; then
    cp "$GENERATED_NOTICE" NOTICE
    exit 0
fi

if ! diff -u NOTICE "$GENERATED_NOTICE"; then
    echo "NOTICE does not match the modules linked into the binary: run 'mise run licenses' and commit NOTICE" >&2
    exit 1
fi
