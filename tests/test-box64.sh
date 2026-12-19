#!/usr/bin/env bash

# test-box64.sh - x86_64 programs of a user's sysroot run under box64
#
# Copyright 2026 elfuse contributors
# SPDX-License-Identifier: Apache-2.0
#
# box64 is an aarch64 program that translates x86_64 Linux programs, started by
# hand: elfuse --sysroot ROOT /usr/bin/box64 PROGRAM. This lane runs the four
# scripts under tests/box64 there, with the sysroot's own x86_64 bash and sh,
# and each script prints PASS or FAIL for each of its steps.
#
# elfuse fetches no box64. GUEST_BOX64_SYSROOT names a sysroot that holds an
# aarch64 /usr/bin/box64 with the aarch64 libraries it loads, and x86_64 bash,
# coreutils, perl and sqlite3 with the x86_64 libraries they need: a Debian
# amd64 root with the arm64 box64 package unpacked over it is one. Rosetta is
# kept out with --no-rosetta, so an x86_64 program only runs if box64 runs it.
#
# Fails, rather than skips, when the variable is unset or the sysroot lacks
# box64 or a shell: a lane that was asked for and ran nothing has not passed.
#
# Usage: GUEST_BOX64_SYSROOT=ROOT tests/test-box64.sh [path/to/elfuse]

set -euo pipefail

ELFUSE_INPUT="${1:-build/elfuse}"
case "$ELFUSE_INPUT" in
    /*) ELFUSE="$ELFUSE_INPUT" ;;
    *) ELFUSE="$(pwd)/$ELFUSE_INPUT" ;;
esac
ROOT="${GUEST_BOX64_SYSROOT:-}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# shellcheck source=tests/lib/report.sh
. "$SCRIPT_DIR/lib/report.sh"

# e_machine of an ELF file, as the decimal value of its two little-endian bytes,
# or nothing when the file is not an ELF.
elf_machine()
{
    [ "$(head -c 4 "$1" 2> /dev/null | od -An -c | tr -d ' ')" = '177ELF' ] \
        || return 0
    od -An -j 18 -N 2 -t u2 "$1" | tr -d ' '
}

if [ -z "$ROOT" ]; then
    printf 'test-box64: GUEST_BOX64_SYSROOT is not set; it names the sysroot to run\n' >&2
    exit 1
fi
if [ ! -x "$ELFUSE" ]; then
    printf 'elfuse binary not found: %s\n' "$ELFUSE" >&2
    exit 1
fi

# 183 is EM_AARCH64 and 62 is EM_X86_64. Resolved from inside the sysroot,
# because /bin is a relative link to usr/bin in a merged-usr root and /bin/sh a
# link to the shell.
resolve()
{
    (cd "$ROOT" 2> /dev/null && realpath "$1" 2> /dev/null) || true
}
if [ "$(elf_machine "$(resolve usr/bin/box64)")" != 183 ]; then
    printf 'test-box64: no aarch64 /usr/bin/box64 under %s\n' "$ROOT" >&2
    exit 1
fi
for sh in bin/sh bin/bash; do
    if [ "$(elf_machine "$(resolve "$sh")")" != 62 ]; then
        printf 'test-box64: no x86_64 /%s under %s\n' "$sh" "$ROOT" >&2
        exit 1
    fi
done

require_timeout

# A box64 start plus a fork costs seconds here, and a script starts dozens of
# programs, so the shared 10 s default is far too tight.
SCRIPT_TIMEOUT="${BOX64_SCRIPT_TIMEOUT:-300}"

# Run one script of tests/box64 under box64 and pass on each PASS or FAIL line
# it prints, prefixed with the script's name. The step count is checked too, so
# that a script that dies halfway is a failure.
#   box64_script SCRIPT SHELL STEPS
box64_script()
{
    local script="$1" shell="$2" steps="$3"
    local out rc line seen=0
    set +e
    out="$("$TIMEOUT" "$SCRIPT_TIMEOUT" "$ELFUSE" --no-rosetta \
        --sysroot "$ROOT" --env PATH=/usr/bin:/bin --env HOME=/root \
        --env BOX64_NOBANNER=1 --env BOX64_LOG=0 /usr/bin/box64 "$shell" \
        -c "$(cat "$SCRIPT_DIR/box64/$script")" "$script" \
        2> /dev/null < /dev/null)"
    rc=$?
    set -e
    while IFS= read -r line; do
        case "$line" in
            "PASS "*)
                seen=$((seen + 1))
                pass=$((pass + 1))
                printf 'PASS %s: %s\n' "$script" "${line#PASS }"
                ;;
            "FAIL "*)
                seen=$((seen + 1))
                fail=$((fail + 1))
                printf 'FAIL %s: %s\n' "$script" "${line#FAIL }"
                ;;
        esac
    done <<< "$out"
    if [ "$rc" -ne 0 ]; then
        fail=$((fail + 1))
        printf 'FAIL %s: exit status %s after %s step(s)\n' "$script" "$rc" "$seen"
    elif [ "$seen" -ne "$steps" ]; then
        fail=$((fail + 1))
        printf 'FAIL %s: %s step(s) ran, expected %s\n' "$script" "$seen" "$steps"
    fi
}

box64_script bash.sh /bin/bash 10
box64_script coreutils.sh /bin/sh 11
box64_script perl.sh /bin/sh 10
box64_script sqlite3.sh /bin/sh 6

report_summary
[ "$fail" -eq 0 ]
