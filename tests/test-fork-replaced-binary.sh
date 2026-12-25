#!/usr/bin/env bash

# test-fork-replaced-binary.sh - fork survives a replaced elfuse binary
#
# Copyright 2026 elfuse contributors
# SPDX-License-Identifier: Apache-2.0
#
# fork starts the elfuse binary that is on disk, which a rebuild may have
# replaced since the guest started. A child of another build reads a header of
# its own size and then refuses the magic. This lane puts a script in the place
# of the binary that does so with a header longer than the current one. The
# parent has to send that much without waiting for the child first.
#
# Usage: tests/test-fork-replaced-binary.sh <elfuse> <test-fork-replaced-binary>

set -euo pipefail

# shellcheck source=tests/lib/report.sh
. "$(dirname "$0")/lib/report.sh"
require_timeout

tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/elfuse-replaced.XXXXXX")"
trap 'rm -rf "$tmpdir"' EXIT

cp "$1" "$tmpdir/elfuse"
cat > "$tmpdir/other" << 'EOF'
#!/usr/bin/env bash
# --fork-child FD is among the arguments.
while [ "$1" != --fork-child ]; do shift; done
head -c 640 <&"$2" | wc -c > "${0%/*}/read"
exit 1
EOF
chmod +x "$tmpdir/other"

mkfifo "$tmpdir/go"
"$TIMEOUT" 20 "$tmpdir/elfuse" "$2" < "$tmpdir/go" > "$tmpdir/out" 2> "$tmpdir/log" &
pid=$!
exec 3> "$tmpdir/go"
for ((i = 0; i < 100; i++)); do
    if grep -q ready "$tmpdir/out" || ! kill -0 "$pid" 2> /dev/null; then
        break
    fi
    sleep 0.1
done
mv -f "$tmpdir/other" "$tmpdir/elfuse"
echo go >&3 || true

rc=0
wait "$pid" || rc=$?
cat "$tmpdir/out"
if [ "$rc" -eq 124 ]; then
    echo "test-fork-replaced-binary: fork still waits after 20 s"
elif [ "$rc" -eq 0 ] && [ "$(tr -d ' ' < "$tmpdir/read" 2> /dev/null)" != 640 ]; then
    echo "test-fork-replaced-binary: the other build did not get a header"
    rc=1
fi
[ "$rc" -eq 0 ] || cat "$tmpdir/log" >&2
exit "$rc"
