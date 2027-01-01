#!/usr/bin/env bash

# test-fork-overlay-refused.sh - fork when the child cannot map a shared file
#
# Copyright 2026 elfuse contributors
# SPDX-License-Identifier: Apache-2.0
#
# macOS refuses a writable shared mapping of a file with the immutable flag,
# also through a descriptor that was opened for writing before. This lane sets
# the flag on the file that tests/test-fork-overlay-refused.c has mapped.
#
# Usage: tests/test-fork-overlay-refused.sh <elfuse> <test-fork-overlay-refused>

set -euo pipefail

# shellcheck source=tests/lib/report.sh
. "$(dirname "$0")/lib/report.sh"
require_timeout

tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/elfuse-refused.XXXXXX")"
trap 'chflags -R nouchg "$tmpdir"; rm -rf "$tmpdir"' EXIT

head -c 16384 /dev/zero > "$tmpdir/file"
mkfifo "$tmpdir/go"
"$TIMEOUT" 20 "$1" "$2" "$tmpdir/file" < "$tmpdir/go" > "$tmpdir/out" 2> "$tmpdir/log" &
pid=$!
exec 3> "$tmpdir/go"
for ((i = 0; i < 100; i++)); do
    if grep -q ready "$tmpdir/out" || ! kill -0 "$pid" 2> /dev/null; then
        break
    fi
    sleep 0.1
done
chflags uchg "$tmpdir/file"
echo go >&3 || true

rc=0
wait "$pid" || rc=$?
cat "$tmpdir/out"
if [ "$rc" -eq 124 ]; then
    echo "test-fork-overlay-refused: still running after 20 s"
elif [ "$rc" -eq 0 ] && ! grep -q 'overlay re-install .* failed' "$tmpdir/log"; then
    echo "test-fork-overlay-refused: the host did not refuse the mapping"
    rc=1
fi
[ "$rc" -eq 0 ] || cat "$tmpdir/log" >&2
exit "$rc"
