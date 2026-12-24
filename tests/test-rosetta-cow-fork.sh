#!/usr/bin/env bash

# test-rosetta-cow-fork.sh - fork memory isolation under Rosetta
#
# Copyright 2026 elfuse contributors
# SPDX-License-Identifier: Apache-2.0
#
# Runs tests/test-cow-fork.c as an x86_64 guest: parent, child and grandchild
# must not see each other's writes, also when the parent writes a page after the
# fork that the child only reads. They see the same when fork copies the memory
# instead, so the trace has to show that a child got the memory entry.
#
# Fixture: tests/fixtures/rosetta/x86_64-rosetta-cow-fork (vendored x86_64 ELF).
#
# Usage: tests/test-rosetta-cow-fork.sh [path/to/elfuse]

set -euo pipefail

ELFUSE_INPUT="${1:-build/elfuse}"
case "$ELFUSE_INPUT" in
    /*) ELFUSE="$ELFUSE_INPUT" ;;
    *) ELFUSE="$(pwd)/$ELFUSE_INPUT" ;;
esac

ROSETTA_PATH="${MATRIX_ROSETTA_TRANSLATOR:-/Library/Apple/usr/libexec/oah/RosettaLinux/rosetta}"
COW_FORK_BIN="$(pwd)/tests/fixtures/rosetta/x86_64-rosetta-cow-fork"

# shellcheck source=tests/lib/report.sh
. "$(dirname "$0")/lib/report.sh"

if [ ! -x "$ROSETTA_PATH" ]; then
    printf 'rosetta translator not found at %s\n' "$ROSETTA_PATH" >&2
    exit 77
fi
if [ ! -x "$ELFUSE" ]; then
    printf 'elfuse binary not found: %s\n' "$ELFUSE" >&2
    exit 1
fi

require_timeout

if [ ! -x "$COW_FORK_BIN" ]; then
    printf 'vendored Rosetta cow-fork fixture missing under tests/fixtures/rosetta/\n' >&2
    exit 77
fi

trace="$(mktemp "${TMPDIR:-/tmp}/elfuse-rosetta-cow-fork.XXXXXX")"
trap 'rm -f "$trace"' EXIT

rc=0
out="$("$TIMEOUT" 30 "$ELFUSE" --verbose "$COW_FORK_BIN" 2> "$trace")" || rc=$?
if [ "$rc" -eq 0 ] && grep -q 'test-cow-fork: .* 0 failed' <<< "$out"; then
    report_pass "cow-fork"
else
    report_fail "cow-fork: rc=$rc"
    printf '%s\n' "$out" >&2
    tail -n 100 "$trace" >&2
fi
if grep -q 'CoW fork via a memory entry' "$trace"; then
    report_pass "cow-fork: memory entry"
else
    report_fail "cow-fork: no child got the memory entry"
fi

report_summary 2
if [ "$fail" -gt 0 ]; then
    exit 1
fi
