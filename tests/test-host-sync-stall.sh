#!/usr/bin/env bash

# test-host-sync-stall.sh - a host flush does not hold up a guest
#
# Copyright 2026 elfuse contributors
# SPDX-License-Identifier: Apache-2.0
#
# Starts tests/test-host-sync-stall.c, runs sync on the host once the guest has
# filled its memory, and returns the guest's exit status: 77 when the guest has
# less than 1 TiB. A guest that hangs is stopped after 60 s, which is a failure.
# On a loaded host, a run with a write or a fork over the limit is skipped too,
# since it shows nothing.
#
# Usage: tests/test-host-sync-stall.sh <elfuse> <test-host-sync-stall>

set -euo pipefail

# shellcheck source=tests/lib/report.sh
. "$(dirname "$0")/lib/report.sh"
require_timeout

out="$(mktemp "${TMPDIR:-/tmp}/elfuse-sync-stall.XXXXXX")"
trap 'rm -f "$out"' EXIT

test_host_busy_mark
"$TIMEOUT" 60 "$1" "$2" > "$out" &
pid=$!

# Wait for the guest to be ready, to skip or to end.
for ((i = 0; i < 300; i++)); do
    if grep -q 'ready\|skipped' "$out" || ! kill -0 "$pid" 2> /dev/null; then
        break
    fi
    sleep 0.1
done
flushed=0
if grep -q ready "$out"; then
    sleep 0.5
    if sync && ! grep -q 'longest write' "$out"; then
        flushed=1
    fi
fi

rc=0
wait "$pid" || rc=$?
cat "$out"
if [ "$rc" -eq 124 ]; then
    echo "test-host-sync-stall: still running after 60 s"
elif [ "$rc" -eq 0 ] && [ "$flushed" -eq 0 ]; then
    echo "test-host-sync-stall: no flush ran beside the guest's writes"
    rc=2
fi
if [ "$rc" -eq 2 ] && test_host_busy_since_mark; then
    echo "test-host-sync-stall: skipped, over the limit on a loaded host"
    rc=77
fi
exit "$rc"
