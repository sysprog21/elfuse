#!/bin/sh
# coreutils.sh - eleven steps of x86_64 coreutils under box64, run by
# tests/test-box64.sh
#
# Copyright 2026 elfuse contributors
# SPDX-License-Identifier: Apache-2.0
#
# The steps of the coreutils script of the box64 survey (issue 561), each
# checked by its output, on files this script makes, so that the result does not
# depend on what else the sysroot holds. The survey's tar step compressed with
# xz, which box64 0.4.4 cannot load on Linux either (liblzma symbols missing);
# this one compresses with gzip.

tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT

# check NAME EXPECTED COMMAND...: PASS when COMMAND exits 0 printing EXPECTED.
check()
{
    name=$1
    want=$2
    shift 2
    out=$("$@" 2> /dev/null)
    rc=$?
    if [ "$rc" -eq 0 ] && [ "$out" = "$want" ]; then
        echo "PASS $name"
    else
        printf 'FAIL %s: rc=%s output=[%s] expected=[%s]\n' \
            "$name" "$rc" "$out" "$want"
    fi
}

mkdir -p "$tmp/f/a/b"
: > "$tmp/f/a/1.py"
: > "$tmp/f/a/b/2.py"
: > "$tmp/f/3.txt"

# shellcheck disable=SC2016  # Expanded by the child shell, not this one.
{
    check sort-par "200000 199999 " \
        sh -c 'seq 1 200000 | sort -rn --parallel=4 -S 10M | head -2 | tr "\n" " "'
    check sha256 \
        "44969d026ed4164dbe77d48d4d359e98ac4057008cafd61723be72bff83e5fd4  -" \
        sh -c 'seq 1 50000 | sha256sum'
    check find 2 sh -c 'find "$1" -name "*.py" | wc -l' sh "$tmp/f"
    check tar-gz 6 \
        sh -c 'tar -C "$1" -cf - f | gzip -c | gunzip -c | tar -tf - | wc -l' \
        sh "$tmp"
    check gzip hello sh -c 'echo hello | gzip | gunzip'
    check sed bonono sh -c 'echo banana | sed s/a/o/g'
    check grep 2 sh -c 'printf "tcp a\nudp b\ntcp c\n" | grep -c tcp'
    check date 1970-01-02 sh -c 'date -u -d @86400 +%F'
    check stat 10 sh -c 'printf 0123456789 > "$1"; stat -c %s "$1"' sh "$tmp/s"
    check xargs 4 sh -c 'seq 1 20 | xargs -P4 -n5 echo | wc -l'
    check split 10 \
        sh -c 'cd "$1" && seq 1 1000 > s && split -l 100 s p_ && ls p_* | wc -l' \
        sh "$tmp"
}
