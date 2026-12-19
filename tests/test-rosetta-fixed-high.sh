#!/usr/bin/env bash

# test-rosetta-fixed-high.sh - fixed mappings under the Rosetta high-VA backing
#
# Copyright 2026 elfuse contributors
# SPDX-License-Identifier: Apache-2.0
#
# Two fixed pages sit inside the range sys_mmap_high_va takes backing from, with
# free space between them, and a 512 MiB high-VA mmap has to fit there without
# touching either page. A fixed mapping that raised mmap_next past mmap_limit,
# or a search that skipped one range covering both pages, fails the mmap with
# ENOMEM; a search that did not step past the lower page clobbers it.
#
# Fixture: tests/fixtures/rosetta/x86_64-rosetta-fixed-high (vendored x86_64
# ELF).
#
# Usage: tests/test-rosetta-fixed-high.sh [path/to/elfuse]

set -euo pipefail

ELFUSE_INPUT="${1:-build/elfuse}"
case "$ELFUSE_INPUT" in
    /*) ELFUSE="$ELFUSE_INPUT" ;;
    *) ELFUSE="$(pwd)/$ELFUSE_INPUT" ;;
esac

ROSETTA_PATH="${MATRIX_ROSETTA_TRANSLATOR:-/Library/Apple/usr/libexec/oah/RosettaLinux/rosetta}"
FIXED_HIGH_BIN="$(pwd)/tests/fixtures/rosetta/x86_64-rosetta-fixed-high"

# shellcheck source=tests/lib/report.sh
. "$(dirname "$0")/lib/report.sh"

total=0

if [ ! -x "$ROSETTA_PATH" ]; then
    printf 'rosetta translator not found at %s\n' "$ROSETTA_PATH" >&2
    exit 77
fi
if [ ! -x "$ELFUSE" ]; then
    printf 'elfuse binary not found: %s\n' "$ELFUSE" >&2
    exit 1
fi

require_timeout

if [ ! -x "$FIXED_HIGH_BIN" ]; then
    printf 'vendored Rosetta fixed-high fixture missing under tests/fixtures/rosetta/\n' >&2
    exit 77
fi

total=$((total + 1))
set +e
fixed_out="$("$TIMEOUT" 30 "$ELFUSE" "$FIXED_HIGH_BIN" 2>&1)"
fixed_rc=$?
set -e
if [ "$fixed_rc" -eq 0 ] \
    && printf '%s\n' "$fixed_out" | grep -q 'fixed-high: all subtests passed'; then
    report_pass "fixed-high"
else
    report_fail "fixed-high: rc=$fixed_rc"
    printf '%s\n' "$fixed_out" >&2
fi

report_summary "$total"
if [ "$fail" -gt 0 ]; then
    exit 1
fi
